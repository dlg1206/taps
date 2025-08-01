#!/usr/bin/env python3
"""
Test the full CISA report loader path with a disposable Neo4j instance.

Prerequisites:
1. Start test Neo4j: docker-compose -f scripts/docker-compose.test.yml up -d
2. Run this script: python scripts/test_full_loader.py
3. Stop test Neo4j: docker-compose -f scripts/docker-compose.test.yml down -v

This script will:
- Connect to the test Neo4j instance
- Load a few sample CISA reports
- Verify the content extraction is working properly

@author Ibrahim Matar
"""
import sys
import os
import time

# Add the taps-db module to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'src', 'taps-db'))

from taps_db.cisa.report import ReportLoader
from taps_db.cisa.dto import ReportType
from taps_db.db.threat_actor_database import ThreatActorDatabase


def wait_for_neo4j(max_attempts=30):
    """Wait for Neo4j to be ready."""
    print("Waiting for Neo4j to start...")

    # Set test environment variables
    os.environ['BOLT_URI'] = 'bolt://localhost'
    os.environ['BOLT_PORT'] = '7688'
    os.environ['NEO4J_USER'] = 'neo4j'
    os.environ['NEO4J_AUTH'] = 'testpassword'

    for i in range(max_attempts):
        try:
            with ThreatActorDatabase():
                print("Neo4j is ready!")
                return True
        except (ConnectionError, RuntimeError) as e:
            if i < max_attempts - 1:
                print(f"Attempt {i+1}/{max_attempts}: Neo4j not ready yet...")
                time.sleep(2)
            else:
                print(f"Failed to connect to Neo4j: {e}")
                return False

    return False


def test_single_report():
    """Test loading a single CISA report."""
    print("\n" + "="*80)
    print("Testing single report load")
    print("="*80)

    with ThreatActorDatabase() as db:
        # Initialize database constraints
        db.load_constraints()

        # Create a loader
        loader = ReportLoader(db, ReportType.ADVISORY)

        # Load a single report
        test_report_id = "aa23-144a"
        print(f"\nLoading report: {test_report_id}")

        try:
            # pylint: disable=protected-access
            loader._save_report_task(test_report_id)
            print("✓ Report loaded successfully")

            # Query the database to verify
            # pylint: disable=protected-access
            with db._driver.session() as session:
                result = session.run(
                    "MATCH (r:CISA_Advisory {id: $id}) RETURN r.content as content",
                    id=test_report_id.upper()
                )
                record = result.single()

                if record:
                    content = record["content"]
                    print("\nContent preview (first 500 chars):")
                    print(content[:500])
                    print("...")

                    # Verify banned content is not present
                    lower_content = content.lower()
                    issues = []

                    banned_phrases = [
                        "contact us",
                        "for more information",
                        "media inquiries"
                    ]

                    for phrase in banned_phrases:
                        if phrase in lower_content:
                            issues.append(f"Found banned phrase: '{phrase}'")

                    if issues:
                        print("\n⚠ Issues found:")
                        for issue in issues:
                            print(f"  - {issue}")
                    else:
                        print("\n✓ Content properly cleaned - no banned phrases found")
                else:
                    print("ERROR: Report not found in database")

        except (ConnectionError, RuntimeError, ValueError) as e:
            print(f"ERROR: Failed to load report: {e}")
            # Re-raise the exception after logging
            raise e


def test_multiple_reports():
    """Test loading multiple reports."""
    print("\n" + "="*80)
    print("Testing multiple report load")
    print("="*80)

    with ThreatActorDatabase() as db:
        # Test with a small set of reports
        test_report_ids = ["aa23-144a", "aa23-187a", "aa23-208a"]

        loader = ReportLoader(db, ReportType.ADVISORY)

        print(f"\nLoading {len(test_report_ids)} reports...")

        try:
            loader.load(test_report_ids)
            print("[SUCCESS]All reports loaded successfully")

            # Verify all reports are in the database
            # pylint: disable=protected-access
            with db._driver.session() as session:
                result = session.run(
                    "MATCH (r:CISA_Advisory) WHERE r.id IN $ids RETURN count(r) as count",
                    ids=[id.upper() for id in test_report_ids]
                )
                count = result.single()["count"]

                print(f"\nFound {count}/{len(test_report_ids)} reports in database")

                if count == len(test_report_ids):
                    print("✓ All reports verified in database")
                else:
                    print("⚠ Some reports may have failed to load")

        except (ConnectionError, RuntimeError, ValueError) as e:
            print(f"ERROR: Failed to load reports: {e}")
            # Re-raise the exception after logging
            raise e


def main():
    """Run all tests."""
    print("CISA Report Loader Integration Test")
    print("=" * 80)

    if not wait_for_neo4j():
        print("\nERROR: Could not connect to Neo4j.")
        print("Make sure to start the test instance with:")
        print("  docker-compose -f scripts/docker-compose.test.yml up -d")
        return 1

    try:
        test_single_report()
        test_multiple_reports()

        print("\n" + "="*80)
        print("✓ All tests completed successfully!")
        print("="*80)

    except (KeyboardInterrupt, SystemExit):
        # Re-raise system interrupts without modification
        # pylint: disable=W0706
        raise
    except (ConnectionError, RuntimeError, ValueError) as e:
        print(f"\n[FAILED]Test failed: {e}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
