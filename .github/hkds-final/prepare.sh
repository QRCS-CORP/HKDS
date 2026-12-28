set -euo pipefail
s=Source/HKDS
mkdir -p evidence
cp .github/hkds-final/queue.c evidence/
{
  head -51 "$s/hkds_queue.h"
  sed -n '81,119p' "$s/hkds_queue.h" | sed 's/^HKDS_EXPORT_API //'
  sed -n '183,230p' "$s/hkds_queue.c"
} > evidence/queue_extract.h
grep -Fx '#define HKDS_QUEUE_MAX_DEPTH 64U' evidence/queue_extract.h
gcc -std=c11 -Wall -Wextra -Werror -fsyntax-only evidence/queue.c
