#!/bin/sh
# Answers one HTTP request with a file from /test/www (run by `nc -lk -e`).
read -r _method path _version
while read -r line; do
  [ "${line%"$(printf '\r')"}" = "" ] && break
done
file="/test/www${path}"
if [ -f "$file" ]; then
  printf 'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' "$(wc -c < "$file")"
  cat "$file"
else
  printf 'HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'
fi
