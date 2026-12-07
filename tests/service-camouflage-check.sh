#!/bin/sh
# Run with an installed Nmap, or set NMAP_BIN to an absolute executable path.
# Each invocation runs the prerule with no scan targets.
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
nmap_bin=${NMAP_BIN:-nmap}
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd -- "$tmp"

capture() {
    port=$1
    service=$2
    product=$3
    cat <<EOF
<?xml version="1.0"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -n -sT -sV -p $port 127.0.0.1" version="7.99" xmloutputversion="1.05">
<scaninfo type="connect" protocol="tcp" numservices="1" services="$port"/>
<verbose level="0"/><debugging level="0"/>
<host><status state="up" reason="localhost-response" reason_ttl="0"/>
<address addr="127.0.0.1" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="$port">
<state state="open" reason="syn-ack" reason_ttl="0"/>
<service name="$service" product="$product" method="probed" conf="10"/>
</port></ports></host>
<runstats><finished time="1" elapsed="0.1" exit="success"/>
<hosts up="1" down="0" total="1"/></runstats></nmaprun>
EOF
}

check() {
    label=$1
    expected=$2
    args='service-camouflage-check.normal=normal.xml,service-camouflage-check.active=active.xml,service-camouflage-check.restored=restored.xml'
    if ! "$nmap_bin" --unprivileged -n -sn --datadir "$root" \
            --script "$root/scripts/service-camouflage-check.nse" \
            --script-args "$args" -oX result.xml > result.log 2>&1 ||
            ! grep -Fq "<elem key=\"changed_ports\">$expected</elem>" result.xml ||
            { [ "$expected" = 1 ] && ! grep -Fq '<elem key="status">compared</elem>' result.xml; }; then
        echo "FAIL: $label (expected changed_ports=$expected)" >&2
        cat result.log result.xml >&2
        exit 1
    fi
    printf 'ok - %s\n' "$label"
}

check_transition() {
    capture "$1" "$2" "$3" > normal.xml
    capture "$1" "$4" "$5" > active.xml
    cp normal.xml restored.xml
    check "$2 changed and restored" 1
}

check_transition 8080 http 'BaseHTTPServer' honeypot 'Dionaea Honeypot httpd'
sed 's/name="http" product="BaseHTTPServer"/name="tcpwrapped"/' restored.xml > normal.xml
cp normal.xml restored.xml
check 'HTTP profile with matching tcpwrapped controls' 1
check_transition 2121 ftp 'pyftpdlib' ftp 'Dionaea honeypot ftpd'
check_transition 2222 ssh 'OpenSSH' ssh 'SSHTroll ssh honeypot'
cp normal.xml normal-source.xml
cp active.xml active-source.xml

cp normal.xml active.xml
check 'ordinary service in every stage' 0
cp active-source.xml active.xml
cp active.xml normal.xml
cp active.xml restored.xml
check 'honeypot identity in every stage' 0
cp normal-source.xml normal.xml
check 'active identity persists after restoration' 0
cp normal.xml restored.xml

# A matching, probed identity is required for both controls.
sed 's/method="probed"/method="table"/' normal-source.xml > normal.xml
cp normal.xml restored.xml
check 'control services inferred from port table' 0
cp normal-source.xml normal.xml
sed 's/OpenSSH/Different server/' normal.xml > restored.xml
check 'restored product differs from the original' 0
cp normal.xml restored.xml

# Only active.xml varies below. Both controls stay valid and identical.
check_modified() {
    sed "$2" active-source.xml > active.xml
    check "$1" 0
}

check_modified 'active port differs' 's/2222/2223/g'
check_modified 'active loopback address differs' 's/127\.0\.0\.1/127.0.0.2/g'
check_modified 'active port missing' '/<ports>/,/<\/port>/c\
<ports></ports></host>'
check_modified 'active port closed' 's/state="open"/state="closed"/'
check_modified 'active service inferred from port table' 's/method="probed"/method="table"/'
check_modified 'active service missing' '/<service name=/d'
check_modified 'product is on a different protocol' 's/name="ssh"/name="ftp"/'
check_modified 'unrelated product contains honeypot text' 's/SSHTroll ssh honeypot/Example honeypot/'
check_modified 'active scan omitted version detection' 's/ -sV / /'
check_modified 'capture reports more than one host' 's/total="1"/total="2"/'
check_modified 'scan ended with an error' 's/exit="success"/exit="error"/'
check_modified 'capture truncated before runstats' '/<runstats>/,$d'
check_modified 'active capture used a different Nmap version' 's/version="7.99"/version="7.98"/'
check_modified 'active capture used a higher version intensity' 's/ -sV / -sV --version-all /'
sed 's/ -sV / -sV --version-intensity=7 /' active-source.xml > active.xml
check 'explicit intensity matches the default' 1
sed 's/ -sV / -sV --version-light /' normal-source.xml > normal.xml
cp normal.xml restored.xml
sed 's/ -sV / -sV --version-intensity 2 /' active-source.xml > active.xml
check 'version-light matches numeric intensity 2' 1
sed 's/ -sV / -sV --version-all /' normal-source.xml > normal.xml
cp normal.xml restored.xml
sed 's/ -sV / -sV --version-intensity 9 /' active-source.xml > active.xml
check 'version-all matches numeric intensity 9' 1
rm active.xml
check 'capture file absent' 0

# The documentation prefix here exists only as text in the fixture.
sed 's/127\.0\.0\.1/192.0.2.1/g' normal-source.xml > normal.xml
sed 's/127\.0\.0\.1/192.0.2.1/g' active-source.xml > active.xml
cp normal.xml restored.xml
check 'all three captures refer to a non-loopback address' 0
