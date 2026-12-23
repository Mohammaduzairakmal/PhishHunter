"""Offline URL heuristics. No submitted URL is visited or fetched."""
from urllib.parse import urlparse
import ipaddress, re

SHORTENERS = {"bit.ly","tinyurl.com","t.co","is.gd","cutt.ly","ow.ly","shorturl.at","buff.ly"}
TERMS = {"login","verify","account","secure","update","password","wallet","payment","signin","confirm","banking"}

def analyze_url(raw_url):
    if not isinstance(raw_url,str): raise ValueError("URL must be text.")
    raw_url = raw_url.strip()
    if not raw_url or len(raw_url)>2048: raise ValueError("Enter a URL between 1 and 2048 characters.")
    parsed = urlparse(raw_url if "://" in raw_url else "http://"+raw_url)
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or "." not in host: raise ValueError("Enter a valid hostname, such as example.com.")
    flags=[]; score=0
    def add(points,title,detail):
        nonlocal score
        score += points
        flags.append({"points":points,"title":title,"detail":detail})
    if parsed.scheme.lower()!="https": add(15,"Not using HTTPS","The URL does not use HTTPS. This alone does not prove it is malicious.")
    try:
        ipaddress.ip_address(host)
        add(25,"IP address used as hostname","The address uses a raw IP instead of a conventional domain.")
    except ValueError: pass
    if "@" in parsed.netloc: add(25,"At-sign in address","An @ symbol can make the true destination harder to recognise.")
    if host.startswith("xn--") or ".xn--" in host: add(20,"Internationalised domain encoding","The hostname contains punycode, which can be used in look-alike domains.")
    if host in SHORTENERS: add(15,"URL shortener","The shortened link hides its final destination.")
    if len(host.split("."))>=5: add(10,"Many subdomains","The hostname contains several subdomain levels.")
    if len(raw_url)>100: add(10,"Unusually long URL","Long URLs can obscure the important part of an address.")
    text=(host+parsed.path+"?"+parsed.query).lower()
    matched=sorted(t for t in TERMS if re.search(r"(^|[^a-z])"+re.escape(t)+r"([^a-z]|$)",text))
    if matched: add(min(20,5*len(matched)),"Sensitive words in URL","Found terms sometimes used in deceptive links: "+", ".join(matched)+".")
    try:
        if parsed.port is not None and parsed.port not in (80,443): add(10,"Unusual port",f"The URL specifies port {parsed.port}.")
    except ValueError: add(10,"Invalid port format","The URL contains a port that could not be parsed.")
    score=min(score,100)
    level="high" if score>=50 else "medium" if score>=25 else "low"
    label={"high":"High risk indicators","medium":"Some risk indicators","low":"Few risk indicators"}[level]
    return {"url":raw_url,"score":score,"level":level,"label":label,"flags":flags,"checks_run":8,
            "disclaimer":"Heuristic result only. A low score does not prove a URL is safe. PhishHunter does not visit or verify the website."}
