#!/usr/bin/env python3
"""
Test script for CISA content extraction improvements.
This script validates that the new extraction logic filters out unwanted content.

Run from taps directory: python scripts/test_cisa_extractor.py
"""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src', 'taps-db'))

import requests
from bs4 import BeautifulSoup

# Import the actual function from the module
from taps_db.cisa.report import extract_clean_content


def test_extraction():
    """Test the extraction on real CISA pages."""
    
    # Sample CISA URLs to test
    test_urls = [
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-141a",
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-093a",
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa25-163a",
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-290a",
        "https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-317a"
    ]
    
    for url in test_urls:
        print("-" * 80)
        print(f"Testing: {url}")
        print("-" * 80)
        
        try:
            # Fetch the page
            response = requests.get(url, timeout=10)
            response.raise_for_status()
            
            # Parse HTML
            soup = BeautifulSoup(response.text, 'lxml')
            
            # Find the content section
            section = soup.find(class_='l-page-section__content')
            
            if not section:
                print("ERROR: Could not find content section")
                continue
            
            # Extract with our new method
            cleaned = extract_clean_content(section)
            
            # Show first 500 chars
            print("Cleaned content preview (first 500 chars):")
            print(cleaned[:500])
            print("...")
            
            # Validate that banned content is removed
            lower_content = cleaned.lower()
            issues = []
            
            # Check for banned prefixes
            banned_found = []
            for line in cleaned.split('\n'):
                line_lower = line.lower().strip()
                for banned in ["contact", "for more information", "media inquiries"]:
                    if line_lower.startswith(banned):
                        banned_found.append(line[:50] + "...")
            
            if banned_found:
                issues.append(f"Found banned prefixes: {banned_found}")
            
            # Check if tables/figures are present (they shouldn't be)
            if '<table' in lower_content or '<figure' in lower_content:
                issues.append("HTML tags found in output (should be text only)")
            
            # Report results
            print("\nValidation:")
            if issues:
                print("ISSUES FOUND:")
                for issue in issues:
                    print(f"  - {issue}")
            else:
                print("✓ Content appears properly cleaned")
                
            print(f"\nTotal content length: {len(cleaned)} characters")
            
        except Exception as e:
            print(f"ERROR: Failed to process {url}: {e}")
        
        print()


if __name__ == "__main__":
    print("CISA Content Extractor Test")
    print("=" * 80)
    test_extraction() 