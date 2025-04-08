from db.database import Relationship, Node

"""
File: structure.py
Description: Structure enums for database

@author Derek Garcia
"""


class Code(Node):
    """
    Tables for Grounded Theory coding
    """
    CODE_TAG = 'code_tag'
    CONCEPT = 'concept'
    CATEGORY = 'category'
    PROPERTY = 'property'
    THEORY = 'theory'


class Data(Node):
    """
    Tables for data collection
    """
    CAMPAIGN = 'campaign'
    COUNTRY = 'country'
    CONSEQUENCE = 'consequence'
    THREAT_GROUP = 'threat_group'
    THREAT_ACTOR = 'threat_actor'
    THREAT_ACTOR_TYPE = 'threat_actor_type'
    CVE = 'cve'
    CWE = 'cwe'
    TECHNICAL_IMPACT = 'technical_impact'


class CodeAssociation(Relationship):
    """
    Join tables for codes
    """
    # Code tags - GT
    CONCEPT__CODE_TAG = 'concept__code_tag'
    CATEGORY__CONCEPT = 'category__concept'
    PROPERTY__CATEGORY = 'property__category'
    THEORY_PROPERTY = 'theory__property'
    # Code tags - Data
    CAMPAIGN__CODE_TAG = 'campaign__code_tag'
    CONSEQUENCE__CODE_TAG = 'consequence__code_tag'
    COUNTRY__CODE_TAG = 'country__code_tag'
    CVE__CODE_TAG = 'cve__code_tag'
    CWE__CODE_TAG = 'cwe__code_tag'
    TECHNICAL_IMPACT__CODE_TAG = 'technical_impact__code_tag'
    THREAT_ACTOR__CODE_TAG = 'threat_actor__code_tag'
    THREAT_GROUP__CODE_TAG = 'threat_group__code_tag'


class DataAssociation(Relationship):
    """
    Join tables for data
    """

    CAMPAIGN__COUNTRY = 'campaign__country'
    CAMPAIGN__CONSEQUENCE = 'campaign__consequence'
    THREAT_ACTOR__CAMPAIGN = 'threat_actor__campaign'
    THREAT_ACTOR__COUNTRY = 'threat_actor__country'
    THREAT_ACTOR__CONSEQUENCE = 'threat_actor__consequence'
    THREAT_ACTOR__CVE = 'threat_actor__cve'
    THREAT_GROUP__CAMPAIGN = 'threat_group__campaign'
    THREAT_GROUP__COUNTRY = 'threat_group__country'
    THREAT_GROUP__CONSEQUENCE = 'threat_group__consequence'
    THREAT_GROUP__CVE = 'threat_group__cve'
    THREAT_GROUP__THREAT_ACTOR = 'threat_group__threat_actor'
    THREAT_GROUP__THREAT_GROUP = 'threat_group__threat_group'
    CVE__CWE = 'cve__cwe'
    CVE__CONSEQUENCE = 'cve__consequence'
    CWE__TECHNICAL_IMPACT = 'cwe__technical_impact'


# all the association mappings
_associations = {
    (Code.CONCEPT, Code.CODE_TAG): CodeAssociation.CONCEPT__CODE_TAG,
    (Code.CATEGORY, Code.CONCEPT): CodeAssociation.CATEGORY__CONCEPT,
    (Code.PROPERTY, Code.CATEGORY): CodeAssociation.PROPERTY__CATEGORY,
    (Code.THEORY, Code.PROPERTY): CodeAssociation.THEORY_PROPERTY,
    (Data.CAMPAIGN, Code.CODE_TAG): CodeAssociation.CAMPAIGN__CODE_TAG,
    (Data.CONSEQUENCE, Code.CODE_TAG): CodeAssociation.CONSEQUENCE__CODE_TAG,
    (Data.COUNTRY, Code.CODE_TAG): CodeAssociation.COUNTRY__CODE_TAG,
    (Data.CVE, Code.CODE_TAG): CodeAssociation.CVE__CODE_TAG,
    (Data.CWE, Code.CODE_TAG): CodeAssociation.CWE__CODE_TAG,
    (Data.TECHNICAL_IMPACT, Code.CODE_TAG): CodeAssociation.TECHNICAL_IMPACT__CODE_TAG,
    (Data.THREAT_ACTOR, Code.CODE_TAG): CodeAssociation.THREAT_ACTOR__CODE_TAG,
    (Data.THREAT_GROUP, Code.CODE_TAG): CodeAssociation.THREAT_GROUP__CODE_TAG,
    (Data.CAMPAIGN, Data.COUNTRY): DataAssociation.CAMPAIGN__COUNTRY,
    (Data.CAMPAIGN, Data.CONSEQUENCE): DataAssociation.CAMPAIGN__CONSEQUENCE,
    (Data.THREAT_ACTOR, Data.CAMPAIGN): DataAssociation.THREAT_ACTOR__CAMPAIGN,
    (Data.THREAT_ACTOR, Data.COUNTRY): DataAssociation.THREAT_ACTOR__COUNTRY,
    (Data.THREAT_ACTOR, Data.CONSEQUENCE): DataAssociation.THREAT_ACTOR__CONSEQUENCE,
    (Data.THREAT_ACTOR, Data.CVE): DataAssociation.THREAT_ACTOR__CVE,
    (Data.THREAT_GROUP, Data.CAMPAIGN): DataAssociation.THREAT_GROUP__CAMPAIGN,
    (Data.THREAT_GROUP, Data.COUNTRY): DataAssociation.THREAT_GROUP__COUNTRY,
    (Data.THREAT_GROUP, Data.CONSEQUENCE): DataAssociation.THREAT_GROUP__CONSEQUENCE,
    (Data.THREAT_GROUP, Data.CVE): DataAssociation.THREAT_GROUP__CVE,
    (Data.THREAT_GROUP, Data.THREAT_ACTOR): DataAssociation.THREAT_GROUP__THREAT_ACTOR,
    (Data.THREAT_GROUP, Data.THREAT_GROUP): DataAssociation.THREAT_GROUP__THREAT_GROUP,
    (Data.CVE, Data.CWE): DataAssociation.CVE__CWE,
    (Data.CVE, Data.CONSEQUENCE): DataAssociation.CVE__CONSEQUENCE,
    (Data.CWE, Data.TECHNICAL_IMPACT): DataAssociation.CWE__TECHNICAL_IMPACT
}


def get_association(table_a: Code | Data, table_b: Code | Data) -> Relationship:
    """
    Get the association join table for two tables

    :param table_a: Table
    :param table_b: Table
    :raises ValueError: If there is no association between the tables
    :return: JoinTable
    """
    # try as requested
    association = _associations.get((table_a, table_b))
    if association:
        return association
    # try as opposite
    association = _associations.get((table_b, table_a))
    if association:
        return association
    # dne
    raise ValueError(f"'{table_a}' and '{table_b}' do not have an association")
