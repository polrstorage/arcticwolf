# The probes' command, as in ../deployment.yaml, which says what it shows:
# an NFS NULL call to this server, its reply checked byte for byte.
exec 3<>/dev/tcp/127.0.0.1/2049
printf '\x80\x00\x00\x28\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x02\x00\x01\x86\xa3\x00\x00\x00\x03\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00' >&3
[ "$(head -c 28 <&3 | od -An -tx1 | tr -d ' \n')" = 80000018000000010000000100000000000000000000000000000000 ]
