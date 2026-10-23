import re, sys, os
sys.stdout.reconfigure(encoding='utf-8', errors='replace')

path = sys.argv[1]
for line in open(path, encoding='utf8', errors='replace'):
    m = re.search(r'\\contentsline \{(section|figure|table)\}\{\\numberline \{([^}]*)\}(.*?)\}\{(\d+)\}\{', line)
    if not m:
        continue
    kind, num, title, page = m.groups()
    title = title.replace('\\ignorespaces ', '').replace('{', '').replace('}', '')
    print(f"{kind:8} {num:6} {title[:55]:55} p{page}")
