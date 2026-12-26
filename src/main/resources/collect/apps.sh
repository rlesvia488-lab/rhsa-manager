# RHSA Manager: read-only search for Apache httpd, Tomcat, WSO2, Spring Boot and Java libraries.
# Only reads file names and version strings. It never runs a program it finds and writes nothing.
# __ROOTS__ and __PATHS__ are filled in by RHSA Manager (checked against a strict character list first).
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; export LC_ALL PATH
renice -n 19 $$ >/dev/null 2>&1; ionice -c3 -p $$ >/dev/null 2>&1

# Applications running right now. Only the listed options are read, never the whole command line.
RUN=$(ps -eo args= 2>/dev/null | grep -aoE -e '-jar +/[^ ]+|-Dcarbon\.home=/[^ ]+|-Dcatalina\.(home|base)=/[^ ]+' | sed -E 's/^-jar +//; s/^-D[^=]*=//' | sort -u)
echo "$RUN" | while read -r p; do [ -n "$p" ] && echo "RUNNING|$p"; done

DIRS=""
for d in __ROOTS__; do [ -d "$d" ] && DIRS="$DIRS $d"; done
for p in $RUN; do
  case "$p" in *[!A-Za-z0-9._/+-]*) continue;; esac
  [ -f "$p" ] && p=$(dirname "$p")
  case "$p" in /|/usr|/etc|/var|/tmp|/proc*|/sys*) continue;; esac
  [ -d "$p" ] && DIRS="$DIRS $p"
done

if [ -n "$DIRS" ]; then
  find $DIRS -xdev \( -path '*/containers/storage' -o -path '*/docker/overlay2' -o -name .git -o -name .m2 \) -prune -o \
    -type f \( -name '*.jar' -o -name '*.war' -o -name httpd -o -name RELEASE-NOTES -o -path '*/bin/version.txt' -o -path '*/bin/wso2carbon-version.txt' \) -print 2>&1 |
  sort -u | while IFS= read -r p; do
    case "$p" in
      "find: "*) echo "ERR|$p";;
      *.jar|*.war) echo "FILE|$p";;
      */httpd)
        v=$(grep -aoE -m1 'Apache/2\.[0-9]+\.[0-9]+' "$p" 2>/dev/null | head -n1)
        [ -n "$v" ] && echo "HTTPD|$p|${v#Apache/}|$(rpm -qf "$p" 2>/dev/null | grep -v 'not owned')";;
      */RELEASE-NOTES)
        v=$(grep -aoE -m1 'Apache Tomcat Version [0-9.]+' "$p" 2>/dev/null | head -n1)
        [ -n "$v" ] && echo "TOMCAT|${p%/RELEASE-NOTES}|${v##* }";;
      */bin/*version.txt)
        h=${p%/bin/*}
        t=$(grep -ai -m1 wso2 "$p" 2>/dev/null | tr -d '\r|')
        if [ -n "$t" ]; then
          echo "WSO2|$h|$t"
          for u in "$h/updates/config.json" "$h/updates/product.txt"; do
            [ -r "$u" ] && grep -aoE '"?(update[-_]?level|name|version|channel)"?[ ]*[:=][ ]*"?[A-Za-z0-9._-]+' "$u" 2>/dev/null | while read -r l; do echo "WSO2UPD|$h|$l"; done
          done
        fi;;
    esac
  done

  # Libraries packed inside Spring Boot jars and wars: entry names are readable in the zip as plain text.
  find $DIRS -xdev \( -path '*/containers/storage' -o -path '*/docker/overlay2' -o -path '*/repository/components' -o -name .git -o -name .m2 \) -prune -o \
    -type f \( -name '*.jar' -o -name '*.war' \) -size +500k -print 2>/dev/null | sort -u | while IFS= read -r p; do
    grep -aoE '(BOOT-INF|WEB-INF)/lib/[A-Za-z0-9._+-]+\.jar' "$p" 2>/dev/null | sort -u | while read -r n; do echo "NESTED|$p|${n##*/}"; done
  done
fi

# Files Qualys named in its results: are they still there?
for p in __PATHS__; do
  if [ -e "$p" ]; then echo "PATH|$p|present"
  elif [ -x "$(dirname "$p")" ] || [ ! -e "$(dirname "$p")" ]; then echo "PATH|$p|absent"
  else echo "PATH|$p|unreadable"; fi
done
echo "END|ok"
