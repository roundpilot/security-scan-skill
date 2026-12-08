"""Reply-line keywords for the s6 and s10 parsers and the capture hook; standard library only, no stage script."""
import re

# markdown decoration before a reply line's keyword and around it and its colon or full stop; what follows is never touched
KEYWORD = re.compile(r"[\s*_#>`+-]*(ID|VERDICT|CVSS|VERIFIED|CORRECTED|REJECTED)(?![A-Za-z0-9])[*_`]*(?:([:.])[*_`]*)?(?=\s|$)")


def plain(line):
    """line with the markdown decoration around its leading keyword and colon removed (KEYWORD)."""
    m = KEYWORD.match(line)
    return m.group(1) + (m.group(2) or "") + line[m.end():] if m else line
