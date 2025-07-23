"""
manual_validate.py

A simple script to manually validate the CISA content extractor.

This script fetches a single CISA advisory, saves the raw HTML,
runs the cleaning function, and saves the cleaned text. This allows
for a side-by-side comparison to confirm the extractor is working correctly.

Usage:
1. Make sure your virtual environment is active.
2. Run from the project root: python scripts/manual_validate.py
"""
import os
import sys
import requests
from bs4 import BeautifulSoup

# Add the taps-db module to the path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src'))

from taps_db.cisa.report import extract_clean_content

# --- Configuration ---
# A known good URL for a CISA advisory with lots of tables and boilerplate
VALIDATION_URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141a"
BEFORE_FILE = "validation_before.html"
AFTER_FILE = "validation_after.txt"
# ---

def validate():
    print("--- CISA Content Extractor Manual Validation ---")
    print(f"Fetching URL: {VALIDATION_URL}")

    try:
        response = requests.get(VALIDATION_URL, timeout=10)
        response.raise_for_status()
        html_content = response.text
    except requests.exceptions.RequestException as e:
        print(f"Error fetching URL: {e}")
        return

    # --- Save the "Before" state ---
    with open(BEFORE_FILE, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"Successfully saved raw HTML to '{BEFORE_FILE}'")

    # --- Run the cleaning function ---
    soup = BeautifulSoup(html_content, 'lxml')
    content_section = soup.find(class_='l-page-section__content')

    if not content_section:
        print("Error: Could not find the main content section in the HTML.")
        return

    cleaned_text = extract_clean_content(content_section)

    # --- Save the "After" state ---
    with open(AFTER_FILE, "w", encoding="utf-8") as f:
        f.write(cleaned_text)
    print(f"Successfully saved cleaned text to '{AFTER_FILE}'")
    print("\n--- Validation Complete ---")
    print("Please open the two files and compare them:")
    print(f"1. {BEFORE_FILE} (The raw HTML)")
    print(f"2. {AFTER_FILE} (The cleaned text)")
    print("\nCheck if tables, contact info, and disclaimers have been removed.")

if __name__ == "__main__":
    validate() 