#!/bin/bash
rsyslogd
/usr/sbin/sshd
/var/ossec/bin/wazuh-control start
tail -f /var/ossec/logs/ossec.log
