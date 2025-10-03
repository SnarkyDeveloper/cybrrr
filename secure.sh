#!/bin/bash

# if [[ $EUID -ne 0 ]]; then
#    echo "This script must be run as root" 
#    exit 1
# fi


if [[ -z "$1" ]]; then
    LOG="secure_script.log"
else
    LOG="$1"
fi

function log {
    if [[ ! -f "$LOG" ]]; then
        touch "$LOG"
        chmod 600 "$LOG"
    fi
    if [[ ! -w "$LOG" ]]; then
        echo "Log file $LOG is not writable."
        exit 1
    fi
    if [[ "$2" == "cmd" ]]; then
        echo "$(date +'%Y-%m-%d %H:%M:%S') - Suggested command: $1" >> "$LOG"
    else
        echo "$(date +'%Y-%m-%d %H:%M:%S') - $1" >> "$LOG"
    fi
}

function secure_ssh {
    if ! command -v sshd &> /dev/null; then
        log "sshd could not be found, skipping SSH hardening."
        return
    fi

    permits=$(grep -iE '^(#)?Permit(Root|Empty)' /etc/ssh/sshd_config)

    if [[ $(echo "$permits" | awk 'NR==1 {print $2}') != "no" ]]; then
        log "Root Login is not disabled."
        log "sed -i 's/PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config" "cmd"
    elif [[ $(echo "$permits" | awk 'NR==1 {print $1}') != "#" ]]; then # if starts with # remove it
        log "Root Login is commented."
        log "sed -i 's/PermitRootLogin.*/#&/' /etc/ssh/sshd_config" "cmd"
    fi

    if [[ $(echo "$permits" | awk 'NR==2 {print $2}') != "no" ]]; then
        log "PermitEmptyPasswords is not disabled."
        log "sed -i 's/PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config" "cmd"
    elif [[ $(echo "$permits" | awk 'NR==2 {print $1}') != "#" ]]; then # if starts with # remove it
        log "PermitEmptyPasswords is commented."
        log "sed -i 's/PermitEmptyPasswords.*/#&/' /etc/ssh/sshd_config" "cmd"
    fi
}

function firewall {
    if ! command -v ufw &> /dev/null; then
        log "sudo apt-get install ufw" "cmd"
    fi

    status=$(ufw status | head -n 1)

    if [[ "$status" == "Status: inactive" ]]; then
        log "Firewall is inactive."
        log "sudo ufw enable" "cmd"
    else
        log "Firewall is active."
    fi

    ssh_rule=$(ufw status | grep -iE 'ssh|22/tcp')

    if [[ -z "$ssh_rule" ]]; then
        log "SSH rule is not set in the firewall."
        log "sudo ufw allow ssh" "cmd"
    else
        log "SSH rule is already set in the firewall."
    fi
}

function users {
    # EXTREMELY thorough user checks, logs a ton but very useful for securing points in cyber patriots :3
    # Checks:
        # - missing home directories
        # - duplicate UIDs
        # - system and subordinate users with interactive shells
        # - users with UID 0
        # - users with no passwords
        # - locked accounts
        # - expired accounts
        # - users without password aging policies
        # - users with writable home directories
        # - users with authorized SSH keys in their home directories

    mh ="$(awk -F: '{ if ($6 && $6!="" && system("[ -d \""$6"\" ]")!=0) print $1 " -> missing home: " $6 }' /etc/passwd)"
    if [[ -n "$mh" ]]; then
        log "Users with missing home directories:"
        log "$mh"
    fi

    duid="$(awk -F: '{uids[$3]++; names[$3]=names[$3] ? names[$3]","$1 : $1} END {for (u in uids) if (uids[u]>1) print u, uids[u], names[u]}' /etc/passwd)"
    if [[ -n "$duid" ]]; then
        log "Duplicate UIDs found:"
        log "$duid"
    fi

    mixmax="$(cat /etc/login.defs | grep -v '#' | grep -E 'UID_MIN|UID_MAX' | awk '$1 ~ /^[sS]/ {print $2}')"
    if [[ $(echo "$mixmax" | wc -l) -ne 2 ]]; then
        log "Could not find both UID_MIN and UID_MAX in /etc/login.defs"
    else
        sys_uid_min=$(echo "$mixmax" | head -n 1)
        sys_uid_max=$(echo "$mixmax" | awk 'NR==2 {print}')
        sub_uid_min=$(echo "$mixmax" | awk 'NR==3 {print}')
        sub_uid_max=$(echo "$mixmax" | tail -n 1)
        # check for users w/ sys and interactive shell
        sys_users="$(awk -F: -v min="$sys_uid_min" -v max="$sys_uid_max" '($3 >= min) && ($3 <= max) { if ($7 !~ /(\/s?bin\/nologin|\/s?bin\/false|\/usr\/s?bin\/nologin|\/usr\/s?bin\/false)$/) print $1 " -> UID: " $3 " Shell: " $7}' /etc/passwd)"
        if [[ -n "$sys_users" ]]; then
            log "System users with interactive shells found:"
            log "$sys_users"
        fi
        # check for users w/ sub and interactive shell
        sub_users="$(awk -F: -v min="$sub_uid_min" -v max="$sub_uid_max" '($3 >= min) && ($3 <= max) { if ($7 !~ /(\/s?bin\/nologin|\/s?bin\/false|\/usr\/s?bin\/nologin|\/usr\/s?bin\/false)$/) print $1 " -> UID: " $3 " Shell: " $7}' /etc/passwd)"
        if [[ -n "$sub_users" ]]; then
            log "Subordinate users with interactive shells found:"
            log "$sub_users"
        fi
    fi

    root_fakes=$(awk -F: '$3 == 0 && $1 != "root" {print "UID 0 imposter: " $1}' /etc/passwd)
    if [[ -n "$root_fakes" ]]; then
        log "Users with UID 0 found:"
        log "$root_fakes"
    fi

    no_passwd_users=$(awk -F: '($2 == "" ) {print $1 " has no password set."}' /etc/shadow)
    if [[ -n "$no_passwd_users" ]]; then
        log "Users with no passwords set:"
        log "$no_passwd_users"
    fi

    inactive_users=$(awk -F: '$2 ~ /^!/ {print "Locked account: " $1}' /etc/shadow)
    if [[ -n "$inactive_users" ]]; then
        log "Locked users found:"
        log "$inactive_users"
    fi

    expired=$(awk -F: '($8 && $8 < (systime()/86400)) {print "Expired account: " $1 " expired " $8}' /etc/shadow)
    if [[ -n "$expired" ]]; then
        log "Expired user accounts found:"
        log "$expired"
    fi
    
    npass_aging=$(awk -F: '($5 == "" || $6 == "" || $7 == "") {print "No password aging: " $1}' /etc/shadow)
    if [[ -n "$npass_aging" ]]; then
        log "Users without password aging policies:"
        log "$npass_aging"
    fi

    all_write_sh = $(awk -F: '{if ($6 && system("test -d " $6 " && [ -w " $6 " ]")) print "Writable home: " $1 " -> " $6}' /etc/passwd)
    if [[ -n "$all_write_sh" ]]; then
        log "Users with writable home directories found:"
        log "$all_write_sh"
    fi

    ssh_keys=$(find /home -type f -name authorized_keys -exec ls -l {} \;)
    if [[ -n "$ssh_keys" ]]; then
        log "Authorized SSH keys found in user home directories:"
        log "$ssh_keys"
    fi
}


function run {
    # run all security functions
    secure_ssh;
    firewall;
    users;
}
run