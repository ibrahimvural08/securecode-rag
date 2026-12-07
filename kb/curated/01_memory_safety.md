# Memory Safety Patterns (C / C++)

## Stack buffer overflow via unbounded copy (CWE-121, CWE-120, CWE-787)
What to look for: a fixed-size local array (char buf[N]) filled by strcpy, strcat, sprintf, gets, scanf("%s"), or a manual copy loop whose length comes from the input (strlen(input), a length field in a packet, argv) instead of sizeof(buf).
Zero-day hint: custom parsers often copy "until delimiter" (while (*p != ':') *d++ = *p++;) without checking the destination end. Also check memcpy(dst, src, len) where len is attacker-controlled.
Vulnerable:
char name[32]; strcpy(name, argv[1]);
memcpy(hdr, pkt->data, pkt->len);   /* len from network */
Fix: use bounded functions (snprintf, strncpy + explicit NUL, strlcpy), validate len <= sizeof(dst) before copying, prefer std::string / std::vector in C++.

## Heap overflow and size miscalculation (CWE-122, CWE-131, CWE-680)
What to look for: malloc(n * size) or malloc(len + 1) where the multiplication/addition can overflow and wrap to a small number; a buffer allocated with strlen(s) but filled with strlen(s)+1 bytes (missing room for NUL); realloc results not checked.
Fix: check n > SIZE_MAX / size before multiplying, use calloc(n, size), allocate strlen(s) + 1.

## Off-by-one (CWE-193)
What to look for: loops with i <= N over an array of N elements, buf[sizeof(buf)] = '\0', strncpy(dst, src, sizeof(dst)) followed by dst[sizeof(dst)] = 0, comparisons using <= with lengths.
Fix: valid indices are 0..N-1; terminate at buf[sizeof(buf) - 1].

## Out-of-bounds read / write via unchecked index (CWE-125, CWE-787, CWE-129)
What to look for: table[idx] where idx comes from input and is only checked for upper bound (idx < MAX) but is a signed int (negative values pass), or not checked at all. Lookup tables indexed by a byte from a file format.
Fix: use unsigned types or check 0 <= idx && idx < MAX.

## Integer overflow, underflow and signedness (CWE-190, CWE-191, CWE-195)
What to look for: length = a + b or a * b on 32-bit ints from input; size_t len = user_len - HEADER_SIZE when user_len < HEADER_SIZE (wraps to huge value); a signed int length passed to memcpy (negative becomes huge size_t); atoi() results used as sizes.
Fix: validate ranges before arithmetic, use size_t consistently, check for wrap (if (a > SIZE_MAX - b) error).

## Use-after-free and double free (CWE-416, CWE-415)
What to look for: a pointer used after free() on some code path (especially error paths and loops), freeing in one function while a caller still holds the pointer, freeing the same pointer in both an error branch and the cleanup label, objects stored in lists and freed without removal.
Fix: set pointer to NULL immediately after free, single ownership, one cleanup path.

## Format string (CWE-134)
What to look for: printf(user), fprintf(fp, msg), syslog(LOG_INFO, buf), snprintf(out, n, input) where the format argument is a variable that can contain user data. %n allows writes, %x/%s leak memory.
Fix: always use a constant format: printf("%s", user).

## NULL pointer dereference and unchecked return (CWE-476, CWE-252)
What to look for: malloc/fopen/getenv/strchr result used without NULL check; functions that return error codes ignored.
Fix: check every return value before use.

## Uninitialized memory and information leak (CWE-457, CWE-908, CWE-200)
What to look for: struct sent over network or copied to user without memset; variables used on some paths before assignment; reading a buffer beyond the bytes actually received (recv returns fewer bytes).
Fix: initialize memory (= {0}, memset, calloc), only use the number of bytes actually read.

## Race condition / TOCTOU (CWE-367, CWE-362)
What to look for: access()/stat() check followed by open() on the same path; checking a file is not a symlink then writing to it; shared counters or globals modified from multiple threads without locks; temp files with predictable names (CWE-377).
Fix: open first then check with fstat on the descriptor, O_NOFOLLOW, mkstemp, mutexes.
