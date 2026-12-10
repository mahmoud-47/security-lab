# Agent Linux Wazuh — Khady Diouf
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y curl gnupg lsb-release openssh-server rsyslog \
      iptables net-tools iproute2 netcat-openbsd sudo python3 procps vim && \
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list && \
    apt-get update && WAZUH_MANAGER=wazuh.manager WAZUH_AGENT_NAME=khady-diouf apt-get install -y wazuh-agent=4.14.11-1 && \
    useradd -m -s /bin/bash khady && echo 'khady:<mot_de_passe_khady>' | chpasswd && \
    mkdir -p /run/sshd && sed -i 's/^#\?PasswordAuthentication.*/PasswordAuthentication yes/' /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
CMD ["/entrypoint.sh"]
