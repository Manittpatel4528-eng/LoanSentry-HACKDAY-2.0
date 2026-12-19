# LoanSentry — HACKDAY 2.0

**Regional-language fake-loan message and link checker**  
Project: FIN07 | HACKDAY 2.0

LoanSentry is an educational prototype that checks user-entered loan-related messages for configured warning patterns in English, Hindi and Marathi. It presents a rule-based warning score, matched indicators, safety guidance and a downloadable PDF report. It also provides session-based analytics and CSV export.

## Features
- Multilingual message analysis (English, Hindi and Marathi)
- Explainable rule-based warning indicators
- URL pattern checks for configured suspicious characteristics
- Risk category and practical safety steps
- PDF analysis report
- Session-only analytics dashboard and CSV export

## Technology
- Python
- Streamlit
- Regular expressions and URL parsing
- Pandas
- ReportLab

## Run locally
1. Install Python 3.10 or newer.
2. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Ensure `detector.py` is present in the project directory.
4. Start the app:
   ```bash
   streamlit run app.py
   ```

## Important limitations
- This is a rule-based prototype, not a trained AI/ML classifier.
- The score is a warning indicator, not a probability of fraud.
- It does not verify lender registration or query live domain reputation.
- A low score does not prove that a message or URL is legitimate.
- It cannot guarantee detection of every scam.
- Analytics are session-based.

## Repository contents
- `app.py` — Streamlit user interface and analytics
- `detector.py` — detection rules and language-specific explanations (to be added)
- `requirements.txt` — Python dependencies

LoanSentry is an awareness and educational tool, not financial, legal or fraud-verification advice.
