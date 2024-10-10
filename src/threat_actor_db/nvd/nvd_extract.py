import math
import time
from typing import List, Dict

import requests
import json
import re
from datetime import date, timedelta, datetime

"""
file: nvd_extract.py
Description: pulls CVE data from NVD
Documentation: https://nvd.nist.gov/developers/vulnerabilities

@author Derek Garcia
"""
NVD_SLEEP = 6  # prevent rate limiting


DEFAULT_OUT_FILE = "nvd_cves_cwes.json"
NVD_CVE_ENDPOINT = "https://services.nvd.nist.gov/rest/json/cves/2.0"


#
# NVD Methods
#


def nvd_sleep(last_request_time):
    """
    Dynamically calculate sleep time based on last request

    :param last_request_time: datetime of the last time NVD was queried
    :return: none
    """

    # Don't sleep if greater than 6 seconds
    if datetime.now() > (last_request_time + timedelta(seconds=NVD_SLEEP)):
        return

    # Calculate remaining sleep time
    sleep_remaining = timedelta(seconds=NVD_SLEEP) - (datetime.now() - last_request_time)
    time.sleep(sleep_remaining.total_seconds())


def query_nvd(last_request_time, cve_id: str) -> json:
    """
    Query NVD using the CVE endpoint

    :param last_request_time: datetime of the last time NVD was queried
    :param cve_id: ID of cve
    :return: NVD response object
    """
    # Build url and report
    url = f"{NVD_CVE_ENDPOINT}?cveId={cve_id}"
    print(f"Querying NVD | {cve_id} | Endpoint: {url}")

    # Sleep and request
    nvd_sleep(last_request_time)
    r = requests.get(url)
    print("Complete")

    return r.json()

def pull(cve_ids: List[str]) -> Dict[str, List[str]]:
    """
    Pull data from NVD

    :param cve_ids: list of CVEs to get cwes for
    :return: cve: [cwes]
    """

    # init count vars for progress
    last_request_time = datetime.now()
    total_requests = len(cve_ids)
    request_count = 0

    # Get estimated time
    total_time = total_requests * NVD_SLEEP
    m, s = divmod(total_time, 60)
    h, m = divmod(m, 60)
    print(f'Estimated time: {h:d}:{m:02d}:{s:02d}')
    print(f'\rProgress: {request_count / total_requests}%')

    # vars for updating progress
    count = 0
    progress = 0
    nvd_data = {}

    # Get all data over remaining duration of time
    for cve_id in cve_ids:

        # query NVD
        cve = query_nvd(last_request_time, cve_id)['vulnerabilities'][0]['cve']   # only 1
        last_request_time = datetime.now()
        cwes = {}
        # add cwe data, skipp dup
        for cwe in cve['weaknesses']:
            cwes.add(cwe['description'][0]['value'])

        # convert to list
        nvd_data[cve_id] = list(cwes)
        count += 1
        if progress != 100 * round(count / total_requests, 1):
            print(f'\rProgress: {100 * round(count / total_requests, 1)}%')

        progress = 100 * round(count / total_requests, 1)

    return nvd_data


if __name__ == '__main__':
    print("[ NVD CVE and CWE Extraction ]")

    # read cves
    with open('cves_top_exploit.txt', 'r') as file:
        cve_ids = [l.strip() for l in file.readlines()]

    # get output file
    output_file = DEFAULT_OUT_FILE

    # Query NVD
    try:
        print("\nAccessing NVD")
        start_time = datetime.now()
        data = pull(cve_ids)
        print("\nPulled data successfully.")
        print(f"Time elapsed: {datetime.now() - start_time}\n")
    except Exception as e:
        print("There was an issue pulling from NVD")
        print(f"Error: {str(e)}")
        exit(1)

    # Write to file
    try:
        print(f"Writing to {output_file}")
        with open(output_file, 'w') as json_file:
            json.dump(data, json_file, indent=4)
            print(f"Data written to {output_file}\n")
    except Exception as e:
        print("There was an issue writing to file")
        print(f"Error: {str(e)}")
        exit(0)