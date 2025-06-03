"""
File: keyword_search.py

Description: NL parsers that search for keywords

@author Derek Garcia
"""
import re
from typing import List

CVE_RE = re.compile('CVE-\\d{4}-\\d*', flags=re.IGNORECASE)


def find_cves(text: str) -> List[str]:
    """
    Find all CVEs in a given text

    :return: list of any unique CVEs found in text
    """
    return list({match.upper() for match in CVE_RE.findall(text.strip())})
