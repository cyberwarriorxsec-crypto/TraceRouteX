import requests
import json

ip = '8.8.8.8'
url = 'https://ipwho.is/' + ip
response = requests.get(url)
data = response.json()

print(data['country'], data['flag']['emoji']) # Output: United States 🇺🇸
print("---------------------------------\n") # Output: United States 🇺🇸
print(json.dumps(data , indent=2))

 