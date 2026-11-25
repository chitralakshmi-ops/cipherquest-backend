from app import orchestrator
from app.modules import dns_intel

def boom(url):
    raise RuntimeError("simulated crash")

dns_intel.analyze = boom

out = orchestrator.run_investigation("https://example.com", lambda t, d: print(t, d))
a = out["assessment"]
print("RESULT:", a["risk_level"], "| confidence", a["confidence"])
