"""
Security checking utilities:
- Password breach checking via Have I Been Pwned (k-anonymity)
- Password strength analysis (local)
"""

import hashlib
import re
import math
import requests


# Common passwords (top 100 most used - abbreviated list)
COMMON_PASSWORDS = {
    'password', '123456', '12345678', 'qwerty', 'abc123', 'monkey', '1234567',
    'letmein', 'trustno1', 'dragon', 'baseball', 'iloveyou', 'master', 'sunshine',
    'ashley', 'bailey', 'shadow', '123123', '654321', 'superman', 'qazwsx',
    'michael', 'football', 'password1', 'password123', 'batman', 'login',
    'admin', 'welcome', 'hello', 'charlie', 'donald', 'password1234', 'qwerty123',
    'admin123', 'root', 'toor', 'pass', 'test', 'guest', 'master123', 'changeme',
    'hunter2', 'secret', 'password!', 'pass123', 'pass1234', 'p@ssw0rd'
}

# Keyboard patterns
KEYBOARD_PATTERNS = [
    'qwerty', 'qwertyuiop', 'asdfgh', 'asdfghjkl', 'zxcvbn', 'zxcvbnm',
    'qazwsx', 'qweasd', '1qaz2wsx', '1234567890', '0987654321',
    'abcdef', 'abcdefgh', 'abc123', '123abc'
]


def check_password(password: str) -> dict:
    """
    Check if a password has been exposed in data breaches.
    Uses k-anonymity - your password never leaves your machine.
    """
    sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_hash[:5]
    suffix = sha1_hash[5:]

    url = f'https://api.pwnedpasswords.com/range/{prefix}'
    response = requests.get(url, headers={'User-Agent': 'BreachChecker-Learning-Project'})

    if response.status_code != 200:
        raise Exception(f"API error: {response.status_code}")

    hashes = {}
    for line in response.text.splitlines():
        h, count = line.split(':')
        hashes[h] = int(count)

    breach_count = hashes.get(suffix, 0)

    return {
        'breached': breach_count > 0,
        'count': breach_count,
        'hash_prefix': prefix,
        'full_hash': sha1_hash,
    }


def analyze_password_strength(password: str) -> dict:
    """
    Analyze password strength locally - no external calls.
    Returns detailed analysis based primarily on crack time.
    """
    issues = []
    length = len(password)

    has_lower = bool(re.search(r'[a-z]', password))
    has_upper = bool(re.search(r'[A-Z]', password))
    has_digit = bool(re.search(r'\d', password))
    has_special = bool(re.search(r'[!@#$%^&*(),.?":{}|<>_\-+=\[\]\\;\'`~]', password))

    # Calculate charset size for entropy
    charset_size = 0
    if has_lower: charset_size += 26
    if has_upper: charset_size += 26
    if has_digit: charset_size += 10
    if has_special: charset_size += 32

    # Calculate time to crack (this is the PRIMARY metric)
    guesses_per_second = 10_000_000_000  # 10 billion (GPU cluster)
    if charset_size > 0 and length > 0:
        total_combinations = charset_size ** length
        seconds_to_crack = total_combinations / guesses_per_second
        crack_time = format_crack_time(seconds_to_crack)
    else:
        seconds_to_crack = 0
        crack_time = "Instantly"

    # Determine strength based on crack time (in seconds)
    if seconds_to_crack >= 31536000 * 1_000_000:  # 1 million+ years
        strength = "Very Strong"
        color = "green"
    elif seconds_to_crack >= 31536000 * 100:  # 100+ years
        strength = "Strong"
        color = "green"
    elif seconds_to_crack >= 31536000:  # 1+ year
        strength = "Moderate"
        color = "yellow"
    elif seconds_to_crack >= 86400 * 30:  # 1+ month
        strength = "Weak"
        color = "orange"
    else:
        strength = "Very Weak"
        color = "red"

    # Check for common password (overrides everything)
    if password.lower() in COMMON_PASSWORDS:
        strength = "Very Weak"
        color = "red"
        crack_time = "Instantly (common password)"
        issues.insert(0, "This is one of the most commonly used passwords!")

    # Check for keyboard patterns
    lower_pass = password.lower()
    for pattern in KEYBOARD_PATTERNS:
        if pattern in lower_pass:
            issues.append(f"Contains keyboard pattern '{pattern}'")
            break

    # Check for repeated characters (aaa, 111)
    if re.search(r'(.)\1{2,}', password):
        issues.append("Contains repeated characters (aaa, 111)")

    # Check for sequential characters
    for i in range(len(password) - 2):
        if (ord(password[i]) + 1 == ord(password[i+1]) == ord(password[i+2]) - 1):
            issues.append("Contains sequential characters (abc, 123)")
            break

    # Check if it looks like a word (no mixed case, no numbers/symbols)
    is_passphrase = '-' in password or ' ' in password
    word_count = len(password.split('-')) if '-' in password else len(password.split())

    # Generate tips based on what's missing
    tips = []

    if length < 12:
        tips.append("Make it longer - length beats complexity!")

    # Explain why passphrases work
    if is_passphrase and word_count >= 4:
        tips.append("Great passphrase! Random words are easy to remember but hard to crack.")
    elif length < 16 and not is_passphrase:
        tips.append("Try a passphrase: 4+ random words like 'correct-horse-battery-staple'")

    if seconds_to_crack < 31536000 * 100 and not is_passphrase:  # Less than 100 years
        if length < 14:
            tips.append("Each extra character makes it exponentially harder to crack")

    return {
        'strength': strength,
        'color': color,
        'length': length,
        'crack_time': crack_time,
        'has_lowercase': has_lower,
        'has_uppercase': has_upper,
        'has_numbers': has_digit,
        'has_special': has_special,
        'issues': issues,
        'tips': tips,
        'is_passphrase': is_passphrase
    }


def format_crack_time(seconds: float) -> str:
    """Convert seconds to human-readable time."""
    if seconds < 0.001:
        return "Instantly"
    if seconds < 1:
        return "Less than a second"
    if seconds < 60:
        return f"{int(seconds)} seconds"
    if seconds < 3600:
        return f"{int(seconds / 60)} minutes"
    if seconds < 86400:
        return f"{int(seconds / 3600)} hours"
    if seconds < 31536000:
        days = int(seconds / 86400)
        return f"{days} day{'s' if days != 1 else ''}"

    years = seconds / 31536000
    if years < 1000:
        return f"{int(years)} years"
    if years < 1_000_000:
        return f"{int(years / 1000):,} thousand years"
    if years < 1_000_000_000:
        return f"{int(years / 1_000_000):,} million years"
    if years < 1_000_000_000_000:
        return f"{int(years / 1_000_000_000):,} billion years"
    if years < 1_000_000_000_000_000:
        return f"{int(years / 1_000_000_000_000):,} trillion years"
    if years < 1_000_000_000_000_000_000:
        return f"{int(years / 1_000_000_000_000_000):,} quadrillion years"
    if years < 1_000_000_000_000_000_000_000:
        return f"{int(years / 1_000_000_000_000_000_000):,} quintillion years"
    # At this point, compare to universe age (13.8 billion years)
    universe_ages = years / 13_800_000_000
    if universe_ages < 1000:
        return f"{int(universe_ages):,}x the age of the universe"
    elif universe_ages < 1_000_000:
        return f"{int(universe_ages / 1000):,} thousand universe lifetimes"
    elif universe_ages < 1_000_000_000:
        return f"{int(universe_ages / 1_000_000):,} million universe lifetimes"
    elif universe_ages < 1_000_000_000_000:
        return f"{int(universe_ages / 1_000_000_000):,} billion universe lifetimes"
    else:
        return "Trillions of universe lifetimes"


if __name__ == '__main__':
    # Quick test
    test_passwords = ['password', '123456', 'MyP@ssw0rd!', 'correct-horse-battery-staple']

    for pwd in test_passwords:
        print(f"\n{'='*50}")
        print(f"Password: {pwd}")

        # Breach check
        result = check_password(pwd)
        if result['breached']:
            print(f"Breach Status: BREACHED {result['count']:,} times")
        else:
            print("Breach Status: Not found in breaches")

        # Strength analysis
        strength = analyze_password_strength(pwd)
        print(f"Strength: {strength['strength']} ({strength['score']}/100)")
        if strength['issues']:
            print("Issues:", ', '.join(strength['issues'][:2]))
