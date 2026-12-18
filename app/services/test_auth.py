# test_auth.py
# from app.services.auth_checker import check_spf_dkim_dmarc
from auth_checker import check_spf_dkim_dmarc

# test against a real domain with good auth setup
print(check_spf_dkim_dmarc("google.com"))

# test against a freshly-made-up fake domain (should show missing/not_found)
print(check_spf_dkim_dmarc("paypa1-secure-totally-fake-domain.com"))