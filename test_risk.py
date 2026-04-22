from scanners.nmap_scanner import get_risk_level

# test cases
print("Port 80:", get_risk_level("80", "open"))   # expected Medium
print("Port 445:", get_risk_level("445", "open")) # expected High
print("Port 22:", get_risk_level("22", "open"))   # expected Low or Medium depending on your logic
print("Port 80 (closed):", get_risk_level("80", "closed")) # expected Low
