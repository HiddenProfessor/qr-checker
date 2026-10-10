# Think Before You Scan

A security awareness tool for verifying QR code links before opening them. This educational project helps users identify phishing attempts, malware delivery, some social engineering attacks, and other threats hidden behind QR codes.

Currently accessible at <a>https://qr-check.hiddenprofessor.com</a> 

## Purpose

QR codes have become very popular and can now be found almost everywhere, but their convenience comes with security risks. Unlike traditional URLs, QR codes hide their destination until after scanning, making them perfect attack vectors for phishing, credential theft, and malware distribution.

This tool provides:
- **Real-time URL analysis** with threat detection through pattern recognition
- **Educational content** about QR code attack techniques
- **Privacy-first design** with client-side analysis
- **QR code generator** that routes through verification first

## Features

### Comprehensive Threat Detection
- Homoglyph attacks (mixed Latin/Cyrillic/Greek characters)
- Typosquatting of popular brands
- Email tracking and redirect services
- URL shorteners and obfuscation techniques
- Suspicious TLDs and domain patterns
- Base64 encoding and data URLs
- Malware file extensions
- Phishing keywords and social engineering patterns
- Free hosting services commonly used for temporary phishing
- Webhook and API endpoints for data exfiltration

### Educational Resources
- Detailed threat intelligence page covering attack techniques
- Real-world examples and scenarios
- Prevention and detection strategies
- Best practices for individuals and organizations

### Privacy by Design
- Client-side URL analysis (no data sent to servers or anywhere else)
- No tracking or analytics
- Optional external reputation check (clearly labeled)
- Open source and auditable

## Getting Started

### Deployment

This is a static website that can be deployed to any hosting platform:

**GitHub Pages:**
1. Fork this repository
2. Go to Settings → Pages
3. Set source to `main` branch
4. Your site will be available at `https://yourusername.github.io/qr-checker/`

**Netlify/Vercel:**
1. Connect your repository
2. Deploy with default settings (no build step needed)
3. Done!

**Other Static Hosts:**
Simply upload all files to your web server. No server-side processing required.

### Local Development

1. Clone the repository:
```bash
git clone https://github.com/yourusername/qr-checker.git
cd qr-checker
```

2. Serve locally (any method works):
```bash
# Python
python -m http.server 8000

# Node.js
npx http-server

# PHP
php -S localhost:8000
```

3. Open `http://localhost:8000` in your browser

## 📁 Project Structure

```
qr-checker/
├── index.html          # Main verification page
├── threats.html        # Detailed threat intelligence
├── about.html          # Project information
├── generator.html      # QR code generator
├── styles.css          # All styling
├── analyze.js          # URL analysis logic
├── generator.js        # QR generation logic
├── assets/
│   ├── menu.js        # Navigation menu
│   └── shield.svg     # Logo icon
├── serverless/        # Optional serverless functions
│   ├── reputation.js  # URL reputation API
│   └── config.js      # Configuration
└── README.md
```

##  Configuration

### Optional: Reputation API

The tool includes an optional reputation checking feature that requires external API access:

1. Copy `.env.example` to `.env`
2. Configure API endpoints in `serverless/config.js`
3. Deploy serverless functions or API routes based on your platform

The tool works perfectly without this feature - all core analysis is client-side.

## Educational Use

This project was created for cybersecurity education at the university level. Feel free to:

- Use it in classroom demonstrations
- Include it in security awareness training
- Fork and customize for your institution
- Link to it as a resource in course materials

The QR generator feature is particularly useful for demonstrations - create QR codes that route through the verification page first.

## Security Features

### Detection Capabilities
- **Homograph Attacks**: Detects mixed character scripts (Latin, Cyrillic, Greek)
- **Typosquatting**: Identifies fake domains mimicking popular brands
- **Email Tracking**: Flags Mandrill, SendGrid, and similar redirect services
- **URL Obfuscation**: Catches base64 encoding, shorteners, and data URLs
- **Suspicious Patterns**: Identifies phishing keywords and social engineering tactics
- **Domain Anomalies**: Detects IP addresses, unusual ports, suspicious TLDs
- **Malware Indicators**: Flags executable downloads and malicious file types
- **Free Hosting**: Identifies temporary phishing sites on free platforms

### Risk Assessment
- Low Risk: No significant threats detected
- Medium Risk: 1-2 warnings or multiple informational flags
- High Risk: 4+ warnings or confirmed malicious patterns

## Contributing

Contributions are welcome! Areas for improvement:

- The Reputation checker doesn't actually work quite yet... I will fix this when I have time.
- Additional threat detection patterns
- Translation/internationalization
- Enhanced UI/UX
- Mobile app wrapper
- Browser extension version
- Additional educational content

Please ensure any contributions maintain the privacy-first, client-side analysis approach.

## License

This project is open source and available under the MIT License. See LICENSE file for details.

## Disclaimer

This tool is educational and provides heuristic analysis. It cannot guarantee complete protection against all threats. Always:

- Verify important actions through official channels
- Keep software and browsers updated
- Use strong, unique passwords with 2FA
- Trust your instincts - if something seems suspicious, it probably is

## Acknowledgments

Created as part of cybersecurity research and education. Special thanks to the security community for ongoing threat intelligence and best practices.

## 📬 Contact

For questions, suggestions, or security concerns, please open an issue on GitHub.

---

**Remember: The best security tool is an informed, skeptical mind.**
