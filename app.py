"""FraudShield AI - local educational credit-card fraud detection demo.
The RandomForest model is trained on generated synthetic examples, not bank data.
"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse
import json, random, os
from datetime import datetime
import numpy as np
from sklearn.ensemble import RandomForestClassifier

PORT = 5555
FEATURES = ["amount", "amount_ratio", "hour", "txns_last_hour", "international", "online"]

# Build a reproducible synthetic training set for a demonstrable ML workflow.
rng = np.random.default_rng(42)
N = 5000
amount = rng.lognormal(mean=5.1, sigma=1.15, size=N).clip(1, 100000)
avg = rng.lognormal(mean=4.7, sigma=0.8, size=N).clip(1, 50000)
ratio = amount / avg
hour = rng.integers(0, 24, N)
velocity = rng.poisson(1.4, N)
international = rng.binomial(1, 0.16, N)
online = rng.binomial(1, 0.62, N)
# Synthetic label rule creates examples with realistic risk patterns.
risk = ((ratio > 4.0).astype(int) * 2 + (hour <= 5).astype(int) + (velocity >= 5).astype(int) * 2 + international + (amount > 40000).astype(int) + ((international == 1) & (online == 1)).astype(int))
prob = 1 / (1 + np.exp(-(risk - 3.3) * 1.35))
y = rng.binomial(1, prob)
X = np.column_stack([amount, ratio, hour, velocity, international, online])
model = RandomForestClassifier(n_estimators=140, max_depth=10, min_samples_leaf=3, class_weight="balanced", random_state=42)
model.fit(X, y)

transactions = [
    {"id":"TXN-80421","amount":1250,"country":"India","category":"Groceries","hour":14,"risk":8,"status":"Legitimate","time":"10:42 AM"},
    {"id":"TXN-80420","amount":48200,"country":"Unknown","category":"Electronics","hour":2,"risk":91,"status":"High Risk","time":"10:38 AM"},
    {"id":"TXN-80419","amount":890,"country":"India","category":"Food","hour":19,"risk":12,"status":"Legitimate","time":"10:31 AM"},
    {"id":"TXN-80418","amount":18600,"country":"Singapore","category":"Travel","hour":3,"risk":76,"status":"Suspicious","time":"10:26 AM"},
]

COUNTRIES = ["India", "United States", "United Kingdom", "Singapore", "UAE", "Unknown"]
CATEGORIES = ["Groceries", "Food", "Electronics", "Travel", "Fuel", "Shopping", "Entertainment"]

def assess(data):
    amount = float(data.get("amount", 0)); avg = max(float(data.get("card_avg", 1)), 1)
    hour = int(data.get("hour", 12)); velocity = int(data.get("txns_last_hour", 0))
    country = str(data.get("country", "India")); category = str(data.get("category", "Shopping"))
    international = int(country not in ("India", "Unknown"))
    online = int(category in ("Electronics", "Travel", "Shopping", "Entertainment"))
    features = np.array([[amount, amount/avg, hour, velocity, international, online]])
    probability = float(model.predict_proba(features)[0][1])
    score = int(round(probability * 100))
    level = "High Risk" if score >= 70 else "Suspicious" if score >= 40 else "Low Risk"
    reasons=[]
    if amount/avg >= 3: reasons.append(f"Amount is {amount/avg:.1f}× the card's average spend")
    if hour <= 5: reasons.append("Transaction occurred during unusual late-night hours")
    if velocity >= 4: reasons.append("High number of transactions in the last hour")
    if international: reasons.append("Transaction is outside the cardholder's home country")
    if amount >= 30000: reasons.append("Unusually high transaction amount")
    if not reasons: reasons.append("No major unusual pattern detected in the entered details")
    return {"score":score,"level":level,"probability":round(probability*100,1),"reasons":reasons,"features":{"amount_ratio":round(amount/avg,2),"hour":hour,"velocity":velocity,"international":bool(international)}}

class Handler(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        raw = body if isinstance(body, bytes) else body.encode()
        self.send_response(code); self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(raw))); self.send_header("Cache-Control", "no-store"); self.end_headers(); self.wfile.write(raw)
    def do_GET(self):
        path=urlparse(self.path).path
        if path=="/":
            with open(os.path.join(os.path.dirname(__file__),"templates","index.html"),"rb") as f: self._send(200,f.read(),"text/html; charset=utf-8")
        elif path.startswith("/static/"):
            name=os.path.basename(path)
            ext=name.rsplit('.',1)[-1]
            typ={"css":"text/css; charset=utf-8","js":"application/javascript; charset=utf-8"}.get(ext,"application/octet-stream")
            try:
                with open(os.path.join(os.path.dirname(__file__),"static",name),"rb") as f: self._send(200,f.read(),typ)
            except FileNotFoundError: self._send(404,"Not found","text/plain")
        elif path=="/api/stats":
            fraud=sum(t["status"]=="High Risk" for t in transactions); suspicious=sum(t["status"]=="Suspicious" for t in transactions)
            self._send(200,json.dumps({"scanned":len(transactions),"fraud":fraud,"suspicious":suspicious,"at_risk":sum(t["amount"] for t in transactions if t["status"]!="Legitimate"),"transactions":transactions[:12]}))
        else: self._send(404,"Not found","text/plain")
    def do_POST(self):
        if urlparse(self.path).path!="/api/check": self._send(404,"Not found"); return
        try:
            data=json.loads(self.rfile.read(int(self.headers.get("Content-Length",0))))
            if float(data.get("amount",0))<=0 or float(data.get("card_avg",0))<=0: raise ValueError("Amount and card average must be greater than zero.")
            result=assess(data)
            item={"id":f"TXN-{random.randint(81000,99999)}","amount":float(data["amount"]),"country":data.get("country","India"),"category":data.get("category","Shopping"),"hour":int(data.get("hour",12)),"risk":result["score"],"status":"High Risk" if result["score"]>=70 else "Suspicious" if result["score"]>=40 else "Legitimate","time":datetime.now().strftime("%I:%M %p")}
            transactions.insert(0,item); transactions[:]=transactions[:30]
            self._send(200,json.dumps({"result":result,"transaction":item}))
        except Exception as e: self._send(400,json.dumps({"error":str(e)}))
    def log_message(self,*args): pass

if __name__=="__main__":
    print(f"FraudShield AI running at http://localhost:{PORT}")
    ThreadingHTTPServer(("0.0.0.0",PORT),Handler).serve_forever()
