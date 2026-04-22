from scanners.nmap_scanner import parse_nmap_line

# sample nmap output line
line = "80/tcp open http"

# test host
current_host = "127.0.0.1"

# call parser
result = parse_nmap_line(line, current_host)

# print result
print("Input Line:", line)
print("Parsed Result:", result)