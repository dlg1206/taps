"""
File: keyword_search.py

Description: NL parsers that search for keywords

@author Derek Garcia
"""
import re
from typing import List

import pycountry

CVE_RE = re.compile('CVE-\\d{4}-\\d*', flags=re.IGNORECASE)


class CountryFilter:
    def __init__(self):
        """
        Initialize the filter
        """
        country_names = {country.name for country in pycountry.countries}
        country_names.update(
            {country.official_name for country in pycountry.countries if hasattr(country, 'official_name')})
        self._countries = {name.lower() for name in country_names}

    def find_countries(self, text: str) -> List[str]:
        """
        Search text for countries

        :param text: Text to parse
        :return: List of countries found
        """
        lowered = text.lower()
        hits = set()
        for name in self._countries:
            pattern = r'\b' + re.escape(name) + r'\b'
            if re.search(pattern, lowered):
                hits.add(name)
        return sorted(hits)


def find_cves(text: str) -> List[str]:
    """
    Find all CVEs in a given text

    :param text: Text to parse
    :return: list of any unique CVEs found in text
    """
    return list({match.upper() for match in CVE_RE.findall(text.strip())})
