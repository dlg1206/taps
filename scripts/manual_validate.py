#!/usr/bin/env python3
"""
File: manual_validate.py
Description: Manual validation script to check the quality of CISA report content extraction.

This script extracts content from a CISA report URL and saves both the original 
HTML and cleaned text for manual comparison and validation.

@author Ibrahim Matar
"""

import os
import sys
import requests
from taps_db.cisa.report import extract_clean_content

# Allow imports from parent directories
parent_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if parent_dir not in sys.path:
    sys.path.insert(0, parent_dir)

# Add src directory to path
src_dir = os.path.join(parent_dir, 'src')
if src_dir not in sys.path:
    sys.path.insert(0, src_dir)



# Configuration
URL = "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-329a"
BEFORE_FILE = "before_cleanup.html"
AFTER_FILE = "after_cleanup.txt"

def validate():
    """
    Extract and save CISA report content for manual validation.
    
    Creates two files:
    1. before_cleanup.html - Original HTML content
    2. after_cleanup.txt - Cleaned text content
    """
    try:
        print(f"Extracting content from: {URL}")
        print("-" * 80)

        # Extract content
        original_html, cleaned_text = extract_clean_content(URL)

        # Save original HTML
        with open(BEFORE_FILE, 'w', encoding='utf-8') as f:
            f.write(original_html)
        print(f"✓ Original HTML saved to: {BEFORE_FILE}")

        # Save cleaned text
        with open(AFTER_FILE, 'w', encoding='utf-8') as f:
            f.write(cleaned_text)
        print(f"✓ Cleaned text saved to: {AFTER_FILE}")

        print("\n" + "=" * 80)
        print("MANUAL VALIDATION GUIDE")
        print("=" * 80)
        print("Please manually compare these two files:")
        print(f"1. {BEFORE_FILE} (The original HTML)")
        print(f"2. {AFTER_FILE} (The cleaned text)")
        print("\nCheck if tables, contact info, and disclaimers have been removed.")

    except (requests.RequestException, ValueError, RuntimeError) as e:
        print(f"Error during validation: {e}")
        return

    print(f"1. {BEFORE_FILE} (The original HTML)")
    print(f"2. {AFTER_FILE} (The cleaned text)")
    print("\nCheck if tables, contact info, and disclaimers have been removed.")

if __name__ == "__main__":
    validate()
