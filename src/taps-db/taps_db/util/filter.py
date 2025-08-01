"""
File: filter.py

Description: NL parsers that search for keywords

@author Derek Garcia
"""
import re
from typing import List, Set

import pycountry

CVE_RE = re.compile('CVE-\\d{4}-\\d*', flags=re.IGNORECASE)


class Filter:
    """Base class for text filtering operations."""
    def __init__(self, keywords: Set[str]):
        """
        Initialize the filter

        :param keywords: Keywords to search for
        """
        self._keywords = set(keywords)

    def find_keywords(self, text: str) -> List[str]:
        """
        Search text for keywords

        :param text: Text to parse
        :return: List of hits found
        """
        hits = set()
        for name in self._keywords:
            pattern = r'\b' + re.escape(name) + r'\b'
            if re.search(pattern, text, re.IGNORECASE):
                hits.add(name)
        return sorted(hits)


class CountryFilter(Filter):
    """Filter for identifying country names in text."""
    def __init__(self):
        country_names = {country.name for country in pycountry.countries}
        official_names = {
            country.official_name for country in pycountry.countries
            if hasattr(country, 'official_name')
        }
        country_names.update(official_names)
        super().__init__(country_names)


def find_cves(text: str) -> List[str]:
    """
    Find all CVEs in a given text

    :param text: Text to parse
    :return: list of any unique CVEs found in text
    """
    return list({match.upper() for match in CVE_RE.findall(text.strip())})
