"""
Breach Checker Web App - Visual password security tool.

Features:
- Password breach checking (HIBP API with k-anonymity)
- Password strength analysis (local)
- Email breach lookup link (HIBP website)
- Network/DNS info

Run with: python app.py
Then open http://localhost:5000 in your browser.
"""

from flask import Flask, render_template, request, jsonify
import requests
from pwned import check_password, analyze_password_strength

app = Flask(__name__)


@app.route('/')
def index():
    """Serve the main page."""
    return render_template('index.html')


@app.route('/check', methods=['POST'])
def check():
    """API endpoint to check a password for breaches."""
    data = request.get_json()
    password = data.get('password', '')

    if not password:
        return jsonify({'error': 'No password provided'}), 400

    try:
        result = check_password(password)
        return jsonify(result)
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/analyze', methods=['POST'])
def analyze():
    """API endpoint to analyze password strength."""
    data = request.get_json()
    password = data.get('password', '')

    if not password:
        return jsonify({'error': 'No password provided'}), 400

    result = analyze_password_strength(password)
    return jsonify(result)


@app.route('/network-info')
def network_info():
    """Get basic network info using free API."""
    try:
        # Use ipinfo.io free tier (no API key needed for basic info)
        response = requests.get('https://ipinfo.io/json', timeout=5)
        if response.status_code == 200:
            data = response.json()
            return jsonify({
                'ip': data.get('ip', 'Unknown'),
                'city': data.get('city', 'Unknown'),
                'region': data.get('region', 'Unknown'),
                'country': data.get('country', 'Unknown'),
                'org': data.get('org', 'Unknown'),  # Usually shows ISP
                'timezone': data.get('timezone', 'Unknown')
            })
        else:
            return jsonify({'error': 'Could not fetch network info'}), 500
    except Exception as e:
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    print("\n" + "="*55)
    print("   Breach Checker - Password Security Tool")
    print("="*55)
    print("\n   Open http://localhost:5000 in your browser\n")
    print("   Features:")
    print("   - Password breach checking (Have I Been Pwned)")
    print("   - Password strength analyzer")
    print("   - Email breach lookup")
    print("   - Network/DNS information")
    print("\n   Press Ctrl+C to stop the server")
    print("="*55 + "\n")
    app.run(debug=True, port=5000)
