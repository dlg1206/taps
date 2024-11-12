"""
File: threat_actor_database.py
Description: 

@author Derek Garcia
"""
from typing import Callable, List, Any

from db.database import SQLiteDatabase, JoinTable, DDL_PATH
from db.threat_actor_tables import DataAssociation, Code, Data, CodeAssociation
from log.logger import logger


class ThreatActorDatabase(SQLiteDatabase):
    """
    Implementation of SQLiteDatabase interface
    """

    def __init__(self, db_location: str, ddl_location: str = DDL_PATH, force_rebuild: bool = False):
        super().__init__(db_location, ddl_location, force_rebuild)
        self._association_map = {
            CodeAssociation.CONCEPT__CODE_TAG: self.associate_concept_code_tag,
            CodeAssociation.CATEGORY__CONCEPT: self.associate_category_concept,
            CodeAssociation.PROPERTY__CATEGORY: self.associate_property_category,
            CodeAssociation.THEORY_PROPERTY: self.associate_theory_property,
            CodeAssociation.CAMPAIGN__CODE_TAG: self.associate_campaign_code_tag,
            CodeAssociation.CONSEQUENCE__CODE_TAG: self.associate_consequence_code_tag,
            CodeAssociation.COUNTRY__CODE_TAG: self.associate_country_code_tag,
            CodeAssociation.CVE__CODE_TAG: self.associate_cve_code_tag,
            CodeAssociation.CWE__CODE_TAG: self.associate_cwe_code_tag,
            CodeAssociation.TECHNICAL_IMPACT__CODE_TAG: self.associate_technical_impact_code_tag,
            CodeAssociation.THREAT_ACTOR__CODE_TAG: self.associate_threat_actor_code_tag,
            CodeAssociation.THREAT_GROUP__CODE_TAG: self.associate_threat_group_code_tag,
            DataAssociation.CAMPAIGN__COUNTRY: self.associate_campaign_country,
            DataAssociation.CAMPAIGN__CONSEQUENCE: self.associate_campaign_consequence,
            DataAssociation.THREAT_ACTOR__CAMPAIGN: self.associate_threat_actor_campaign,
            DataAssociation.THREAT_ACTOR__COUNTRY: self.associate_threat_actor_country,
            DataAssociation.THREAT_ACTOR__CONSEQUENCE: self.associate_threat_actor_consequence,
            DataAssociation.THREAT_ACTOR__CVE: self.associate_threat_actor_cve,
            DataAssociation.THREAT_GROUP__CAMPAIGN: self.associate_threat_group_campaign,
            DataAssociation.THREAT_GROUP__COUNTRY: self.associate_threat_group_country,
            DataAssociation.THREAT_GROUP__CONSEQUENCE: self.associate_threat_group_consequence,
            DataAssociation.THREAT_GROUP__CVE: self.associate_threat_group_cve,
            DataAssociation.THREAT_GROUP__THREAT_ACTOR: self.associate_threat_group_threat_actor,
            DataAssociation.THREAT_GROUP__THREAT_GROUP: self.associate_threat_group_threat_group,
            DataAssociation.CVE__CWE: self.associate_cve_cwe,
            DataAssociation.CVE__CONSEQUENCE: self.associate_cve_consequence,
            DataAssociation.CWE__TECHNICAL_IMPACT: self.associate_cwe_technical_impact,
        }

    def set_cve(self, cve_name: str, description: str, source: str, searched_nvd: int) -> None:
        """

        :param cve_name:
        :param description:
        :param source:
        :param searched_nvd:
        :return:
        """
        self._update(Data.CVE, [('description', description), ('source', source), ('searched_nvd', searched_nvd)],
                     where_equals=[('cve_name', cve_name)], on_success=f"Updated CVE '{cve_name}'")

    def insert_cwe(self, cwe_id: str, status: str, description: str, source: str) -> None:
        """

        :param cwe_id:
        :param status:
        :param description:
        :param source:
        :return:
        """
        self._insert(Data.CWE,
                     [('cwe_name', cwe_id), ('status', status), ('description', description), ('source', source)],
                     on_success_msg=f"Added new CWE '{cwe_id}'")

    #
    # Coding Associate
    #

    def associate_concept_code_tag(self, concept_name: str, code_tag: str) -> None:
        """
        Add a code tag to a concept

        :param concept_name: Name of concept
        :param code_tag: code tag
        """
        # Ensure values exist
        self._insert(Code.CONCEPT, [('concept_name', concept_name)], on_success_msg=f"Add new concept '{concept_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.CONCEPT__CODE_TAG, [
            ('concept_name', concept_name),
            ('code_tag', code_tag)
        ])

    def associate_category_concept(self, category_name: str, concept_name: str) -> None:
        """
        Add a concept to a category

        :param category_name: Name of category
        :param concept_name: Name of concept
        """
        # Ensure values exist
        self._insert(Code.CATEGORY, [('category_name', category_name)],
                     on_success_msg=f"Add new category '{category_name}'")
        self._insert(Code.CONCEPT, [('concept_name', concept_name)], on_success_msg=f"Add new concept '{concept_name}'")
        # associate
        self._insert(CodeAssociation.CATEGORY__CONCEPT, [
            ('category_name', category_name),
            ('concept_name', concept_name)
        ])

    def associate_property_category(self, property_name: str, category_name: str) -> None:
        """
        Add a category to a property

        :param property_name: Name of property
        :param category_name: Name of category
        """
        # Ensure values exist
        self._insert(Code.PROPERTY, [('property_name', property_name)],
                     on_success_msg=f"Add new property '{property_name}'")
        self._insert(Code.CATEGORY, [('category_name', category_name)],
                     on_success_msg=f"Add new category '{category_name}'")
        # associate
        self._insert(CodeAssociation.PROPERTY__CATEGORY, [
            ('property_name', property_name),
            ('category_name', category_name)
        ])

    def associate_theory_property(self, theory_name: str, property_name: str) -> None:
        """
        Add a property to a theory

        :param theory_name: Name of theory
        :param property_name: Name of property
        """
        # Ensure values exist
        self._insert(Code.THEORY, [('theory_name', theory_name)],
                     on_success_msg=f"Add new theory '{theory_name}'")
        self._insert(Code.PROPERTY, [('property_name', property_name)],
                     on_success_msg=f"Add new property '{property_name}'")
        # associate
        self._insert(CodeAssociation.THEORY_PROPERTY, [
            ('theory_name', theory_name),
            ('property_name', property_name)
        ])

    def associate_campaign_code_tag(self, campaign_name: str, code_tag: str) -> None:
        """
        Add a code for campaign

        :param campaign_name: Name of campaign
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.CAMPAIGN, [('campaign_name', campaign_name)],
                     on_success_msg=f"Add new campaign '{campaign_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.CAMPAIGN__CODE_TAG, [
            ('campaign_name', campaign_name),
            ('code_tag', code_tag)
        ])

    def associate_consequence_code_tag(self, consequence_name: str, code_tag: str) -> None:
        """
        Add a code for consequence

        :param consequence_name: Name of consequence
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.CONSEQUENCE, [('consequence_name', consequence_name)],
                     on_success_msg=f"Add new consequence '{consequence_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.CONSEQUENCE__CODE_TAG, [
            ('consequence_name', consequence_name),
            ('code_tag', code_tag)
        ])

    def associate_country_code_tag(self, country_name: str, code_tag: str) -> None:
        """
        Add a code for country

        :param country_name: Name of country
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.COUNTRY, [('country_name', country_name)], on_success_msg=f"Add new country '{country_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.COUNTRY__CODE_TAG, [
            ('country_name', country_name),
            ('code_tag', code_tag)
        ])

    def associate_cve_code_tag(self, cve_name: str, code_tag: str) -> None:
        """
        Add a code for cve

        :param cve_name: Name of cve
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.CVE, [('cve_name', cve_name)], on_success_msg=f"Add new cve '{cve_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.CVE__CODE_TAG, [
            ('cve_name', cve_name),
            ('code_tag', code_tag)
        ])

    def associate_cwe_code_tag(self, cwe_name: str, code_tag: str) -> None:
        """
        Add a code for cwe

        :param cwe_name: Name of cw
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.CWE, [('cwe_name', cwe_name)], on_success_msg=f"Add new cwe '{cwe_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.CWE__CODE_TAG, [
            ('cwe_name', cwe_name),
            ('code_tag', code_tag)
        ])

    def associate_technical_impact_code_tag(self, technical_impact: str, code_tag: str) -> None:
        """
        Add a code for technical_impact

        :param technical_impact: Name of technical_impact
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.TECHNICAL_IMPACT, [('impact_name', technical_impact)],
                     on_success_msg=f"Add new impact '{technical_impact}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.TECHNICAL_IMPACT__CODE_TAG, [
            ('impact_name', technical_impact),
            ('code_tag', code_tag)
        ])

    def associate_threat_actor_code_tag(self, actor_name: str, code_tag: str) -> None:
        """
        Add a code for actor

        :param actor_name: Name of actor
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.THREAT_ACTOR, [('actor_name', actor_name)],
                     on_success_msg=f"Add new threat actor '{actor_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.THREAT_ACTOR__CODE_TAG, [
            ('actor_name', actor_name),
            ('code_tag', code_tag)
        ])

    def associate_threat_group_code_tag(self, group_name: str, code_tag: str) -> None:
        """
        Add a code for group

        :param group_name: Name of group
        :param code_tag: tag
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Code.CODE_TAG, [('code_tag', code_tag)], on_success_msg=f"Add new code tag '{code_tag}'")
        # associate
        self._insert(CodeAssociation.THREAT_GROUP__CODE_TAG, [
            ('group_name', group_name),
            ('code_tag', code_tag)
        ])

    #
    # Data Associate
    #
    def associate_campaign_country(self, campaign_name: str, country_name: str, sources: str) -> None:
        """
        Associate a campaign with a specific country.

        This method inserts an association between a given campaign and country, including the sources of this association.

        :param campaign_name: The name of the campaign to associate with the country.
        :param country_name: The name of the country to associate with the campaign.
        :param source: A list of sources that reference the association between the campaign and the country.
        """
        # Ensure values exist
        self._insert(Data.CAMPAIGN, [('campaign_name', campaign_name)],
                     on_success_msg=f"Add new campaign '{campaign_name}'")
        self._insert(Data.COUNTRY, [('country_name', country_name)], on_success_msg=f"Add new country '{country_name}'")
        # associate
        self._insert(DataAssociation.CAMPAIGN__COUNTRY, [
            ('campaign_name', campaign_name),
            ('country_name', country_name),
            ('source', sources)
        ])

    def associate_campaign_consequence(self, campaign_name: str, consequence_name: str, source: str) -> None:
        """
        Associate a campaign with a specific consequence.

        This method inserts an association between a given campaign and consequence, including the sources of this association.

        :param campaign_name: The name of the campaign to associate with the consequence.
        :param consequence_name: The name of the consequence to associate with the campaign.
        :param source: A list of sources that reference the association between the campaign and the consequence.
        """
        # Ensure values exist
        self._insert(Data.CAMPAIGN, [('campaign_name', campaign_name)],
                     on_success_msg=f"Add new campaign '{campaign_name}'")
        self._insert(Data.CONSEQUENCE, [('consequence_name', consequence_name)],
                     on_success_msg=f"Add new consequence '{consequence_name}'")
        # associate
        self._insert(DataAssociation.CAMPAIGN__CONSEQUENCE, [
            ('campaign_name', campaign_name),
            ('consequence_name', consequence_name),
            ('source', source)
        ])

    def associate_threat_actor_campaign(self, actor_name: str, campaign_name: str, source: str) -> None:
        """
        Associate a threat actor with a specific campaign.

        This method inserts an association between a given threat actor and campaign, including the sources of this association.

        :param actor_name: The name of the threat actor to associate with the campaign.
        :param campaign_name: The name of the campaign to associate with the threat actor.
        :param sources: A list of sources that reference the association between the threat actor and the campaign.
        """
        # Ensure values exist
        self._insert(Data.THREAT_ACTOR, [('actor_name', actor_name)],
                     on_success_msg=f"Add new threat actor '{actor_name}'")
        self._insert(Data.CAMPAIGN, [('campaign_name', campaign_name)],
                     on_success_msg=f"Add new campaign '{campaign_name}'")
        # associate
        self._insert(DataAssociation.THREAT_ACTOR__CAMPAIGN, [
            ('actor_name', actor_name),
            ('campaign_name', campaign_name),
            ('source', source)
        ])

    def associate_threat_actor_country(self, actor_name: str, country_name: str, source: str) -> None:
        """
        Associate a threat actor with a specific country.

        This method inserts an association between a given threat actor and country, including the sources of this association.

        :param actor_name: The name of the threat actor to associate with the country.
        :param country_name: The name of the country to associate with the threat actor.
        :param source: A list of sources that reference the association between the threat actor and the country.
        """
        # Ensure values exist
        self._insert(Data.THREAT_ACTOR, [('actor_name', actor_name)],
                     on_success_msg=f"Add new threat actor '{actor_name}'")
        self._insert(Data.COUNTRY, [('country_name', country_name)], on_success_msg=f"Add new country '{country_name}'")
        # associate
        self._insert(DataAssociation.THREAT_ACTOR__COUNTRY, [
            ('actor_name', actor_name),
            ('country_name', country_name),
            ('source', source)
        ])

    def associate_threat_actor_consequence(self, actor_name: str, consequence_name: str, source: str) -> None:
        """
        Associate a threat actor with a specific consequence.

        This method inserts an association between a given threat actor and consequence, including the sources of this association.

        :param actor_name: The name of the threat actor to associate with the consequence.
        :param consequence_name: The name of the consequence to associate with the threat actor.
        :param sources: A list of sources that reference the association between the threat actor and the consequence.
        """
        # Ensure values exist
        self._insert(Data.THREAT_ACTOR, [('actor_name', actor_name)],
                     on_success_msg=f"Add new threat actor '{actor_name}'")
        self._insert(Data.CONSEQUENCE, [('consequence_name', consequence_name)],
                     on_success_msg=f"Add new consequence '{consequence_name}'")
        # associate
        self._insert(DataAssociation.THREAT_ACTOR__CONSEQUENCE, [
            ('actor_name', actor_name),
            ('consequence_name', consequence_name),
            ('source', source)
        ])

    def associate_threat_actor_cve(self, actor_name: str, cve_name: str, source: str) -> None:
        """
        Associate a threat actor with a specific CVE (Common Vulnerability and Exposure).

        This method inserts an association between a given threat actor and CVE, including the sources of this association.

        :param actor_name: The name of the threat actor to associate with the CVE.
        :param cve_name: The CVE ID to associate with the threat actor.
        :param sources: A list of sources that reference the association between the threat actor and the CVE.
        """
        # Ensure values exist
        self._insert(Data.THREAT_ACTOR, [('actor_name', actor_name)],
                     on_success_msg=f"Add new threat actor '{actor_name}'")
        self._insert(Data.CVE, [('cve_name', cve_name)], on_success_msg=f"Add new cve '{cve_name}'")
        # associate
        self._insert(DataAssociation.THREAT_ACTOR__CVE, [
            ('actor_name', actor_name),
            ('cve_name', cve_name),
            ('source', source)
        ])

    def associate_threat_group_campaign(self, group_name: str, campaign_name: str, source: str) -> None:
        """
        Associate a threat group with a specific campaign.

        This method inserts an association between a given threat group and campaign, including the sources of this association.

        :param group_name: The name of the threat group to associate with the campaign.
        :param campaign_name: The name of the campaign to associate with the threat group.
        :param source: Source that reference the association between the threat group and the campaign.
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Data.CAMPAIGN, [('campaign_name', campaign_name)],
                     on_success_msg=f"Add new campaign '{campaign_name}'")
        # associate
        self._insert(DataAssociation.THREAT_GROUP__CAMPAIGN, [
            ('group_name', group_name),
            ('campaign_name', campaign_name),
            ('source', source)
        ])

    def associate_threat_group_country(self, group_name: str, country_name: str, source: str) -> None:
        """
        Associate a threat group with a specific country.

        This method inserts an association between a given threat group and country, including the sources of this association.

        :param group_name: The name of the threat group to associate with the country.
        :param country_name: The name of the country to associate with the threat group.
        :param source: Source that reference the association between the threat group and the country.
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Data.COUNTRY, [('country_name', country_name)], on_success_msg=f"Add new country '{country_name}'")
        # associate
        self._insert(DataAssociation.THREAT_GROUP__COUNTRY, [
            ('group_name', group_name),
            ('country_name', country_name),
            ('source', source)
        ])

    def associate_threat_group_consequence(self, group_name: str, consequence_name: str, source: str) -> None:
        """
        Associate a threat group with a specific consequence.

        This method inserts an association between a given threat group and consequence, including the sources of this association.

        :param group_name: The name of the threat group to associate with the consequence.
        :param consequence_name: The name of the consequence to associate with the threat group.
        :param source:Source that reference the association between the threat group and the consequence.
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Data.CONSEQUENCE, [('consequence_name', consequence_name)],
                     on_success_msg=f"Add new consequence '{consequence_name}'")
        # associate
        self._insert(DataAssociation.THREAT_GROUP__CONSEQUENCE, [
            ('group_name', group_name),
            ('consequence_name', consequence_name),
            ('source', source)
        ])

    def associate_threat_group_cve(self, group_name: str, cve_name: str, source: str) -> None:
        """
        Associate a threat group with a specific CVE (Common Vulnerability and Exposure).

        This method inserts an association between a given threat group and CVE, including the sources of this association.

        :param group_name: The name of the threat group to associate with the CVE.
        :param cve_name: The CVE ID to associate with the threat group.
        :param source: Source that reference the association between the threat group and the CVE.
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Data.CVE, [('cve_name', cve_name)], on_success_msg=f"Add new cve '{cve_name}'")
        # associate
        self._insert(DataAssociation.THREAT_GROUP__CVE, [
            ('group_name', group_name),
            ('cve_name', cve_name),
            ('source', source)
        ])

    def associate_threat_group_threat_actor(self, group_name: str, actor_name: str, source: str) -> None:
        """
        Associate a threat group with a specific threat actor.

        This method inserts an association between a given threat group and threat actor, including the sources of this association.

        :param group_name: The name of the threat group to associate with the threat actor.
        :param actor_name: The name of the threat actor to associate with the threat group.
        :param source: Source that reference the association between the threat group and the threat actor.
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Data.THREAT_ACTOR, [('actor_name', actor_name)],
                     on_success_msg=f"Add new threat actor '{actor_name}'")
        # associate
        self._insert(DataAssociation.THREAT_GROUP__THREAT_ACTOR, [
            ('group_name', group_name),
            ('actor_name', actor_name),
            ('source', source)
        ])

    def associate_threat_group_threat_group(self, group_name: str, group_alias: str, source: str) -> None:
        """
        Associate a threat group with another threat group (alias).

        This method inserts an association between a given threat group and its alias, including the sources of this association.

        :param group_name: The name of the threat group to associate with the alias.
        :param group_alias: The alias of the threat group to associate with the primary threat group.
        :param source: Sources that reference the association between the threat group and its alias.
        """
        # Ensure values exist
        self._insert(Data.THREAT_GROUP, [('group_name', group_name)],
                     on_success_msg=f"Add new threat group '{group_name}'")
        self._insert(Data.THREAT_GROUP, [('group_name', group_alias)],
                     on_success_msg=f"Add new threat group '{group_alias}'")
        # associate
        self._insert(DataAssociation.THREAT_GROUP__THREAT_GROUP, [
            ('group_name', group_name),
            ('group_alias', group_alias),
            ('source', source)
        ])

    def associate_cve_cwe(self, cve_name: str, cwe_name: str, source: str) -> None:
        """
        Associate a CVE (Common Vulnerability and Exposure) with a specific CWE (Common Weakness Enumeration).

        This method inserts an association between a given CVE and CWE, including the sources of this association.

        :param cve_name: The CVE ID to associate with the CWE.
        :param cwe_name: The CWE ID to associate with the CVE.
        :param source: Source that reference the association between the CVE and the CWE.
        """
        # Ensure values exist
        self._insert(Data.CVE, [('cve_name', cve_name)], on_success_msg=f"Add new cve '{cve_name}'")
        self._insert(Data.CWE, [('cwe_name', cwe_name)], on_success_msg=f"Add new cwe '{cwe_name}'")
        # associate
        self._insert(DataAssociation.CVE__CWE, [
            ('cve_name', cve_name),
            ('cwe_name', cwe_name),
            ('source', source)
        ])

    def associate_cve_consequence(self, cve_name: str, consequence_name: str, source: str) -> None:
        """
        Associate a CVE (Common Vulnerability and Exposure) with a specific consequence.

        This method inserts an association between a given CVE and consequence, including the sources of this association.

        :param cve_name: The CVE ID to associate with the consequence.
        :param consequence_name: The name of the consequence to associate with the CVE.
        :param source: Sources that reference the association between the CVE and the consequence.
        """
        # Ensure values exist
        self._insert(Data.CVE, [('cve_name', cve_name)], on_success_msg=f"Add new cve '{cve_name}'")
        self._insert(Data.CONSEQUENCE, [('consequence_name', consequence_name)],
                     on_success_msg=f"Add new consequence '{consequence_name}'")
        # associate
        self._insert(DataAssociation.CVE__CONSEQUENCE, [
            ('cve_name', cve_name),
            ('consequence_name', consequence_name),
            ('source', source)
        ])

    def associate_cwe_technical_impact(self, cwe_name: str, technical_impact: str, source: str) -> None:
        """
        Associate a CWE (Common Weakness Enumeration) with a specific technical impact.

        This method inserts an association between a given CWE and technical impact, including the sources of this association.

        :param cwe_name: The CWE ID to associate with the technical impact.
        :param technical_impact: The technical impact to associate with the CWE.
        :param source: A source that reference the association between the CWE and the technical impact.
        """
        # Ensure values exist
        self._insert(Data.CWE, [('cwe_name', cwe_name)], on_success_msg=f"Add new cwe '{cwe_name}'")
        self._insert(Data.TECHNICAL_IMPACT, [('impact_name', technical_impact)],
                     on_success_msg=f"Add new impact '{technical_impact}'")
        # associate
        self._insert(DataAssociation.CWE__TECHNICAL_IMPACT, [
            ('cwe_name', cwe_name),
            ('impact_name', technical_impact),
            ('source', source)
        ])

    def get_association_method(self, association: JoinTable) -> Callable[[str, str, Any], None] | None:
        """
        Get the corresponding association method for the relationship

        :param association: Association to get
        :return: corresponding association method for the relationship
        """
        method = self._association_map.get(association)
        if not method:
            logger.error_exp(ValueError(f"'{association}' is unknown"))
        return method

    def get_all_unprocessed_cves(self) -> List[str]:
        """
        Get all unprocessed CVEs in the database
        """
        return [entry[0] for entry in self._select(Data.CVE, ['cve_name'], where_equals=[('searched_nvd', 0)])]

    def has_cwe(self, cwe_name: str) -> bool:
        """
        Check if database has the cwe

        :param cwe_name: CWE to check for
        :return: True if has CWE, false otherwise
        """
        return len(self._select(Data.CWE, ['cwe_name'], where_equals=[('cwe_name', cwe_name)])) != 0
