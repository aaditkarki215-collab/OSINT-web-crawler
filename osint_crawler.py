import threading, time, re, requests, csv
from collections import Counter, defaultdict, deque
from urllib.parse import urljoin, urlparse, urldefrag
from urllib.robotparser import RobotFileParser
from bs4 import BeautifulSoup
import tkinter as tk
from tkinter.scrolledtext import ScrolledText
from tkinter import filedialog

STOPWORDS = {"the","and","for","that","with","this","from","have","are","was","were","but","not","you","your","its","they","their","will","can","has","had","been","who","what","when","where","which","a","in","on","of","to","is"}
DEFAULT_SUSPICIOUS = {"login","password","confirm","bank","ssn","credit","paypal","verify","account","invoice"}

_robot_cache = {}
UA = "OSINTCrawler/1.0"
# - 3.3 __init__: GUI initialisation and widget layout in __init__
# - 3.3.b reset_state: Data structure initialisation
# - 3.1.2 allowed: robots.txt compliance
# - 3.3.d crawl: core BFS engine
# - 3.3.e find: keyword search
# - 3.3.f export: CSV export
class OSINTCrawler:
    def __init__(self, master):
        self.m=master; master.title("OSINT Crawler")
        tk.Label(master, text="Start URL:").grid(row=0,column=0,sticky="w")
        self.url=tk.Entry(master,width=50); self.url.grid(row=0,column=1,columnspan=3)
        tk.Label(master,text="Depth:").grid(row=1,column=0,sticky="w")
        self.depth=tk.Entry(master,width=4); self.depth.insert(0,"1"); self.depth.grid(row=1,column=1,sticky="w")
        tk.Label(master,text="Delay(s):").grid(row=1,column=2,sticky="w")
        self.delay=tk.Entry(master,width=4); self.delay.insert(0,"1"); self.delay.grid(row=1,column=3,sticky="w")
        tk.Label(master,text="Suspicious (comma):").grid(row=2,column=0,sticky="w")
        self.sus=tk.Entry(master,width=40); self.sus.insert(0, ",".join(DEFAULT_SUSPICIOUS)); self.sus.grid(row=2,column=1,columnspan=2,sticky="w")
        tk.Button(master,text="Start",command=self.start).grid(row=2,column=3,sticky="e")
        tk.Label(master,text="Search:").grid(row=3,column=0,sticky="w")
        self.search=tk.Entry(master,width=30); self.search.grid(row=3,column=1)
        tk.Button(master,text="Find",command=self.find).grid(row=3,column=2,sticky="w")
        tk.Button(master,text="Export CSV",command=self.export).grid(row=3,column=3,sticky="e")
        self.out=ScrolledText(master,width=90,height=25); self.out.grid(row=4,column=0,columnspan=4,pady=5)
        self.reset_state()

    def reset_state(self):
        # 3.3.b reset_state(): Data Structure Initialisation
        # Initializes Counter and defaultdicts used for word frequencies, URL mappings, and snippets.
        self.freq=Counter(); self.urls=defaultdict(set); self.snips=defaultdict(list); self.visited=set()

    def normalize_url(self, url):
        # 3.3.c normalize_url(): URL normalization helper (used by crawl for deduplication)
        # remove fragment and normalise trailing slash for deduplication
        u = urldefrag(url)[0]
        p = urlparse(u)
        base = f"{p.scheme}://{p.netloc}"
        if u.endswith('/') and u != base + '/':
            u = u.rstrip('/')
        return u

    def log(self,s):
        # 3.3.__ log(): Thread-safe GUI logging used throughout (crawl, errors, alerts)
        self.out.insert(tk.END,s+"\n"); self.out.see(tk.END)

    def allowed(self,url):
        # 3.1.2 allowed(): Robots.txt Compliance Check — caches per-domain RobotFileParser
        p=urlparse(url); base=f"{p.scheme}://{p.netloc}"
        if base not in _robot_cache:
            rp=RobotFileParser(); rp.set_url(urljoin(base,"/robots.txt"))
            try: rp.read()
            except: rp=None
            _robot_cache[base]=rp
        rp=_robot_cache[base]
        return True if rp is None else rp.can_fetch(UA,url)

    def start(self):
        # 3.3.a start(): Reads GUI inputs, resets state and launches crawl thread
        start=self.url.get().strip()
        try: depth=max(0,int(self.depth.get()))
        except: depth=1
        try: delay=float(self.delay.get()); delay=max(0,delay)
        except: delay=1.0
        if not start: return
        self.out.delete("1.0",tk.END); self.reset_state()
        threading.Thread(target=self.crawl, args=(start,depth,delay), daemon=True).start()

    def crawl(self,start,maxd,delay):
        # 3.3.d crawl(): Core BFS crawling engine — fetch, parse, analyse, enqueue same-domain links
        domain=urlparse(start).netloc
        start = self.normalize_url(start)
        q=deque([(start,0)])
        sus=set(w.strip().lower() for w in self.sus.get().split(",") if w.strip()) | DEFAULT_SUSPICIOUS
        while q:
            url,d=q.popleft()
            if url in self.visited or d>maxd: continue
            self.visited.add(url)
            if not self.allowed(url):
                self.m.after(0,lambda u=url: self.log(f"robots blocked: {u}")); continue
            try:
                r=requests.get(url,timeout=6,headers={"User-Agent":UA})
                if 'html' not in r.headers.get('Content-Type',''): continue
                soup=BeautifulSoup(r.text,"html.parser")
                text=' '.join(soup.stripped_strings)
                words=[w for w in re.findall(r"\w{2,}", text.lower()) if w not in STOPWORDS]
                for w in words:
                    self.freq[w]+=1; self.urls[w].add(url)
                for w in set(words)&sus:
                    snippet=' '.join(text.split())[:200]
                    self.snips[w].append((url,snippet))
                    self.m.after(0,lambda w=w: self.log(f"ALERT suspicious '{w}' in {len(self.snips[w])} page(s)"))
                self.m.after(0,lambda u=url,c=len(words): self.log(f"Crawled {u} ({c} words)"))
                for a in soup.find_all('a',href=True):
                    link=urljoin(url,a['href'])
                    link=self.normalize_url(link)
                    if urlparse(link).netloc==domain: q.append((link,d+1))
                time.sleep(delay)
            except Exception as e:
                self.m.after(0,lambda u=url,e=e: self.log(f"Failed {u}: {e}"))
        self.m.after(0,lambda: self.log("Crawl finished."))

    def find(self):
        # 3.3.e find(): Keyword intelligence lookup; displays counts, URLs and snippets in GUI
        w=self.search.get().strip().lower()
        if not w: return
        cnt=self.freq.get(w,0); urls=sorted(self.urls.get(w,[]))
        self.out.insert(tk.END,f"\nSearch '{w}': {cnt} occurrences in {len(urls)} page(s)\n")
        for u in urls: self.out.insert(tk.END,f" - {u}\n")
        for url,s in self.snips.get(w,[]): self.out.insert(tk.END,f"> {url}\n{ s }\n")
        self.out.see(tk.END)

    def export(self):
        # 3.3.f export(): Writes CSV report of words, counts and pipe-separated URLs
        if not self.freq: return
        path=filedialog.asksaveasfilename(defaultextension=".csv",filetypes=[("CSV","*.csv")])
        if not path: return
        with open(path,"w",newline='',encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["word","count","urls"])
            for w,c in self.freq.most_common():
                writer.writerow([w,c,' | '.join(sorted(self.urls[w]))])
        self.log(f"Exported CSV: {path}")

if __name__=="__main__":
    root=tk.Tk(); app=OSINTCrawler(root); root.mainloop()