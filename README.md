# PhishHunter

An educational URL risk-analysis dashboard built with Python, HTML, CSS and JavaScript.

PhishHunter checks URL characteristics using transparent heuristics and explains which signals contributed to its score.

> **Important limitation:** PhishHunter does not visit URLs, fetch website content, check live threat-intelligence feeds, or guarantee a site is safe or malicious. Its score is an educational indicator, not a verdict. HTTPS alone does not prove a site is trustworthy.

## Features
- Responsive dark cybersecurity dashboard.
- Python standard-library HTTP server and JSON API.
- URL checks for HTTP, IP-based hosts, `@` symbols, punycode, common shorteners, excessive subdomains, long URLs, sensitive terms and unusual ports.
- Explainable score and warning details.
- Scan history saved in browser local storage.
- Automated unit tests.
- No paid API, API key, or third-party Python package.

## Requirements
- Python 3.9+
- Modern browser
- VS Code recommended

## Run
1. Open this folder in VS Code.
2. Choose Terminal → New Terminal.
3. Run `python app.py`.
4. Visit http://127.0.0.1:8000.
5. Press Ctrl+C in the terminal to stop the server.

If Windows cannot find Python, install it from https://www.python.org/downloads/ and tick **Add Python to PATH** during installation.

## Tests
Run `python -m unittest discover -s tests -v`.

## API
`POST /api/analyze` accepts JSON such as `{"url":"http://example.com/login"}`.
`GET /api/health` returns the service status.

## Structure
- `app.py` — local web server and API
- `analyzer.py` — URL heuristic engine
- `static/` — frontend interface
- `tests/` — automated tests

## Responsible use
Heuristics can produce false positives and false negatives. Do not use this project as a production security scanner or expose its development server to the public internet.

## Roadmap
- [ ] Configurable, documented heuristic weights
- [ ] CSV export
- [ ] More test cases and continuous integration
- [ ] Optional, responsibly sourced threat-intelligence integration
- [ ] Accessibility improvements

## Contributing
See [CONTRIBUTING.md](CONTRIBUTING.md). Please add tests for behaviour changes and never commit credentials or private URLs.

## License
MIT. See [LICENSE](LICENSE).

## Author
Created and maintained by MOHAMMED UZAIR AKMAL. Replace this placeholder with your name and your GitHub profile after creating your repository.
