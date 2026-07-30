# Save this as test_entropy.py and run it: python test_entropy.py
import socket
import random
import string

def random_string(length=12):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))

# Generate a fake query with a high-entropy subdomain
fake_domain = f"{random_string(14)}.badguy-test-domain.com"
print(f"Testing lookup for: {fake_domain}")
try:
    socket.gethostbyname(fake_domain)
except Exception:
    pass