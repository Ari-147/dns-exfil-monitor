import socket
import random
import string

def random_label(length=14):
    return ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))

print("Firing rapid-fire high entropy queries...")
for _ in range(30):
    # Using .invalid domain so it doesn't actually leak out to real web traffic
    fake_domain = f"{random_label()}.badguy-test-domain.invalid"
    try:
        socket.gethostbyname(fake_domain)
    except Exception:
        pass

print("Burst test complete! Check your sniffer terminal.")