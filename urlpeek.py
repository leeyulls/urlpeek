import ipaddress, sys
from urllib.parse import urlparse, parse_qs

RISKY_TLDS = {"xyz", "zip", "top", "click", "tk", "gq", "ml"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "ow.ly"}
BRANDS = ("google", "paypal", "apple", "microsoft", "amazon", "naver", "kakao")

def defang(url: str) -> str:
    p = urlparse(url)
    scheme = p.scheme.replace("http", "hxxp")
    host = p.netloc.replace(".", "[.]")
    return f"{scheme}://{host}{p.path}" + (f"?{p.query}" if p.query else "")

def inspect_url(url: str) -> dict:
    p = urlparse(url.strip())
    host = (p.hostname or "").lower()
    flags = []
    if "@" in p.netloc:
        flags.append("at_credential_trap")
    try:
        ipaddress.ip_address(host)
        flags.append("raw_ip_host")
    except ValueError:
        pass
    if "xn--" in host:
        flags.append("punycode_idn")
    if host.rsplit(".", 1)[-1] in RISKY_TLDS:
        flags.append("risky_tld")
    if host in SHORTENERS or any(k in parse_qs(p.query) for k in ("url", "redirect", "next", "target")):
        flags.append("redirect_or_shortener")
    if any(b in host for b in BRANDS) and not any(host == f"{b}.com" or host.endswith(f".{b}.com") for b in BRANDS):
        flags.append("brand_lookalike")
    score = min(100, len(flags) * 25)
    return {"url": url, "host": host, "score": score, "flags": flags, "defanged": defang(url)}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("Usage: python urlpeek.py <URL>")
    res = inspect_url(sys.argv[1])
    print(f"Score: {res['score']}/100 | Flags: {', '.join(res['flags']) or 'none'}")
    print(f"Defanged: {res['defanged']}")
