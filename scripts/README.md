# CISA Report Extractor Test Scripts

This directory contains test scripts for validating the CISA report content extraction improvements.

## Scripts

### test_cisa_extractor.py
A standalone script that tests the content extraction logic without database dependencies.

**Usage:**
```bash
python scripts/test_cisa_extractor.py
```

This script:
- Fetches real CISA advisory pages
- Extracts content using the improved extraction logic
- Validates that unwanted content (tables, contact info, disclaimers) is filtered out
- Shows a preview of the cleaned content

### test_full_loader.py
An integration test that validates the full report loading pipeline with a Neo4j database.

**Prerequisites:**
1. Docker and docker-compose installed
2. Port 7688 (Bolt) and 7475 (HTTP) available

**Usage:**
```bash
# 1. Start the test Neo4j instance
docker-compose -f scripts/docker-compose.test.yml up -d

# 2. Run the integration tests
python scripts/test_full_loader.py

# 3. Stop and clean up the test instance
docker-compose -f scripts/docker-compose.test.yml down -v
```

This script:
- Connects to a test Neo4j instance
- Loads sample CISA reports
- Verifies the content is properly cleaned and stored
- Tests both single and batch report loading

## Docker Compose Configuration

The `docker-compose.test.yml` file sets up a disposable Neo4j instance for testing:
- Uses different ports than production (7688 for Bolt, 7475 for HTTP)
- Sets a test password: `testpassword`
- Creates isolated volumes that can be easily cleaned up

## Running All Tests

To run the complete test suite:

```bash
# Quick extraction test (no database needed)
python scripts/test_cisa_extractor.py

# Full integration test (requires Docker)
docker-compose -f scripts/docker-compose.test.yml up -d
python scripts/test_full_loader.py
docker-compose -f scripts/docker-compose.test.yml down -v
```

## Notes

- These scripts are for local development and testing only
- The test Neo4j instance uses different ports to avoid conflicts with any production instance
- Always clean up the test instance with `down -v` to remove test data 