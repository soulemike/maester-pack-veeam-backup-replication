#!/usr/bin/env bash
# Source this file; call initialize_owned_linux_guest only on the attested lab VM.
initialize_owned_linux_guest() {
    if (($# != 4)); then return 2; fi
    local run_id="$1" expected_hostname="$2" public_key="$3" source_cidr="$4"
    [[ "$run_id" =~ ^[a-fA-F0-9-]{36}$ && "$expected_hostname" =~ ^mpvbr-[a-z0-9-]+$ &&
       "$source_cidr" =~ ^10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$ &&
       "$public_key" =~ ^(ssh-ed25519|ecdsa-sha2-nistp256)[[:space:]][A-Za-z0-9+/]+={0,2}([[:space:]][A-Za-z0-9._@-]+)?$ ]] || return 2
    [[ $(id -u) == 0 && $(hostname -s) == "$expected_hostname" ]] || return 3
    . /etc/os-release
    [[ "$ID" == ubuntu && ( "$VERSION_ID" == 22.04 || "$VERSION_ID" == 24.04 ) ]] || return 3
    local owner=/etc/mpvbrlab-owner
    if [[ -e "$owner" ]]; then
        [[ -f "$owner" && ! -L "$owner" && "$(cat "$owner")" == "$run_id" ]] || return 3
    else
        # An existing account or configuration is not an owned blank guest.
        [[ ! -e /home/opagent && ! -e /etc/ssh/sshd_config.d/90-mpvbrlab.conf ]] || return 3
    fi
    local fingerprint
    fingerprint=$(ssh-keygen -lf <(printf '%s\n' "$public_key") 2>/dev/null) || return 2
    [[ -n "$fingerprint" ]] || return 2
    apt-get update -qq || return 4
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends openssh-server ca-certificates curl python3 || return 4
    if ! id opagent >/dev/null 2>&1; then useradd --create-home --shell /bin/bash opagent || return 4; fi
    install -d -m 700 -o opagent -g opagent /home/opagent/.ssh || return 4
    printf '%s\n' "$public_key" > /home/opagent/.ssh/authorized_keys || return 4
    chown opagent:opagent /home/opagent/.ssh/authorized_keys || return 4
    chmod 600 /home/opagent/.ssh/authorized_keys || return 4
    # Only the lab user is affected; never configure a password or root login.
    printf 'Match User opagent\n    PasswordAuthentication no\n    PubkeyAuthentication yes\n' > /etc/ssh/sshd_config.d/90-mpvbrlab.conf || return 4
    chmod 600 /etc/ssh/sshd_config.d/90-mpvbrlab.conf
    /usr/sbin/sshd -t || return 4
    printf '%s\n' "$run_id" > "$owner" || return 4
    chmod 600 "$owner"
    systemctl enable --now ssh || return 4
    systemctl reload ssh || return 4
    # Azure NSG must separately enforce source CIDR; do not flush/change an existing firewall.
    printf 'GuestReady=true SourceCidr=%s\n' "$source_cidr"
    # Host keys are public. Parent verifies these against trusted Run Command output before SSH.
    for key in /etc/ssh/ssh_host_*_key.pub; do
        [[ -f "$key" ]] && ssh-keygen -lf "$key"
    done
}
