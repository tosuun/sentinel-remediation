#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd ~/ceng374-olcum/twisted

package=python3-twisted
baseline=24.3.0-1ubuntu0.2
target=24.3.0-1ubuntu0.3
old_file="${package}_${baseline}_all.deb"
new_file="${package}_${target}_all.deb"
cache=/var/cache/apt/archives

# Use the two packages already prepared on the measurement VM.
for file in "$old_file" "$new_file"; do
  test "$(dpkg-deb -f "$file" Package)" = "$package"
done
test "$(dpkg-deb -f "$old_file" Version)" = "$baseline"
test "$(dpkg-deb -f "$new_file" Version)" = "$target"

results=$(mktemp -d "$PWD/sonuclar-XXXXXX")
echo "Kayıt klasörü: $results"
sudo -v
TIMEFORMAT='real %3R s'
installed_version() {
  dpkg-query -W -f='${Version}\n' "$package"
}

for trial in 1 2 3; do
  echo "Tur $trial hazırlanıyor..."
  sudo install -m 644 "$new_file" "$cache/$new_file"
  sudo dpkg -i "./$old_file" > "$results/hazirlik-$trial.log" 2>&1 || {
    tail -n 12 "$results/hazirlik-$trial.log"
    exit 1
  }
  installed_version | grep -Fx "$baseline"
  log="$results/tur-$trial.log"
  if {
    time {
      sudo apt-get -y --no-download --no-remove --only-upgrade install "$package=$target" &&
      installed_version | grep -Fx "$target" &&
      /usr/bin/python3 -c 'from twisted.mail.imap4 import IMAP4Server; IMAP4Server(); print("Twisted IMAP: OK")'
    }
  } > "$log" 2>&1; then
    echo "Tur $trial: $(tail -n 1 "$log")"
  else
    tail -n 12 "$log"
    exit 1
  fi
done
