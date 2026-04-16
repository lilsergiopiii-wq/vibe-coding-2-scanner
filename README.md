# Vibe Coding 2 - AI Web Interface Scanning

This project is a small Flask based web interface that runs a **light TCP scan** against **one instructor approved lab target only** and displays open ports plus detected services.

## Features

- Approved target is prefilled and restricted in the backend
- Safe light scan using top TCP ports only
- Service detection with a simple analyst summary
- Clean web dashboard for class demonstration and screenshot submission

## Lab Only Notice

This project is for **authorized classroom lab targets only**. Do not modify or run it against public or unauthorized systems.

## How to Run

1. Install Python 3
2. Install Nmap
3. Install dependencies:

```bash
pip install -r requirements.txt
```

4. Open `app.py` and replace the `APPROVED_TARGET` value with your professor's approved lab host
5. Start the app:

```bash
python app.py
```

6. Open the local URL shown in the terminal, usually:

```bash
http://127.0.0.1:5000
```

7. Click **Run Safe Scan**

## Suggested GitHub Repo Contents

- `app.py`
- `templates/index.html`
- `static/style.css`
- `requirements.txt`
- `README.md`
- One screenshot showing the interface running on the approved lab target

## Screenshot for Submission

After you replace the approved target and run the scan in your lab, take a screenshot of the page showing the target and results. Add that image to the repo before submitting the GitHub link.
