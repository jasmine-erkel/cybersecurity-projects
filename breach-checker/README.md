# Breach Checker

A visual web application to check if passwords have been exposed in data breaches, using the Have I Been Pwned API with k-anonymity.

## How K-Anonymity Works

The clever part: **your password never leaves your machine**.

```
1. You type: "password123"
                    |
                    v
2. We hash it locally: "CBFDAC6008F9CAB4083784CBD1874F76618D2A97"
                    |
                    v
3. We send only first 5 chars: "CBFDA" --> to HIBP API
                    |
                    v
4. API returns ~500 hashes starting with "CBFDA"
                    |
                    v
5. We check locally if our full hash matches any
                    |
                    v
6. Result: Found in 3,861,493 breaches!
```

The API never sees your password OR your full hash - just 5 characters that could match thousands of different passwords.

## Setup

```bash
pip install -r requirements.txt
```

## Usage

```bash
python app.py
```

Then open http://localhost:5000 in your browser.

## Features

- Clean, modern dark theme interface
- Step-by-step visualization of the k-anonymity process
- Shows hash values so you understand what's happening
- Mobile-friendly responsive design
- Clear visual feedback (green = safe, red = breached)

## API

The app also exposes a simple JSON API:

```bash
curl -X POST http://localhost:5000/check \
  -H "Content-Type: application/json" \
  -d '{"password": "test"}'
```

Response:
```json
{
  "breached": true,
  "count": 86495,
  "hash_prefix": "A94A8",
  "full_hash": "A94A8FE5CCB19BA61C4C0873D391E987982FBBD3"
}
```

## Credits

Powered by [Have I Been Pwned](https://haveibeenpwned.com) by Troy Hunt.
