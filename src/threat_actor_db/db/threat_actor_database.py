"""
File: threat_actor_database.py
Description: 

@author Derek Garcia
"""
import re
from sqlite3 import IntegrityError
from typing import Callable, List, Any

from db.database import Table, SQLiteDatabase, JoinTable, DDL_PATH
from db.tables import DataAssociation, Code, Data, CodeAssociation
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

    #
    # Coding inserts
    #

    def insert_code_tag(self, tag_name: str, notes: str = None) -> None:
        """
        Insert code tag

        :param tag_name: Name of tag
        :param notes: optional notes
        """
        self._insert(Code.CODE_TAG, [('tag_name', tag_name), ('notes', notes)],
                     on_success_msg=f"Inserted code tag '{tag_name}'")

    def insert_concept(self, concept_name: str, description: str, notes: str = None) -> None:
        """
         Insert concept

        :param concept_name: Name of concept
        :param description: Description of concept
        :param notes: optional notes
        """
        self._insert(Code.CONCEPT, [('concept_name', concept_name), ('description', description), ('notes', notes)],
                     on_success_msg=f"Inserted concept '{concept_name}'")

    def insert_category(self, category_name: str, description: str, notes: str = None) -> None:
        """
        Insert category

        :param category_name: Name of category
        :param description: Description of category
        :param notes: optional notes
        """
        self._insert(Code.CATEGORY, [('category_name', category_name), ('description', description), ('notes', notes)],
                     on_success_msg=f"Inserted category '{category_name}'")

    def insert_property(self, property_name: str, description: str, notes: str = None) -> None:
        """
         Insert property

        :param property_name: Name of property
        :param description: Description of property
        :param notes: optional notes
        """
        self._insert(Code.PROPERTY, [('property_name', property_name), ('description', description), ('notes', notes)],
                     on_success_msg=f"Inserted property '{property_name}'")

    def insert_theory(self, theory_name: str, description: str, notes: str = None) -> None:
        """
         Insert theory

        :param theory_name: Name of theory
        :param description: Description of theory
        :param notes: optional notes
        """
        self._insert(Code.THEORY, [('theory_name', theory_name), ('description', description), ('notes', notes)],
                     on_success_msg=f"Inserted theory '{theory_name}'")

    #
    # Data Inserts
    #

    def insert_campaign(self, campaign_name: str, description: str, sources: List[str], notes: str = None) -> None:
        """
        Insert campaign
        
        :param campaign_name: Name of the attack campaign
        :param description: Description of the attack campaign
        :param sources: List of url sources of data
        :param notes: optional notes
        """
        self._insert(Data.CAMPAIGN, [
            ('campaign_name', campaign_name),
            ('description', description),
            ('sources', ', '.join(sources)),
            ('notes', notes)], on_success_msg=f"Inserted campaign '{campaign_name}'")

    def insert_country(self, country_name: str, notes: str = None) -> None:
        """
        Insert country

        :param country_name: Name of the attack country

        :param notes: optional notes
        """
        self._insert(Data.COUNTRY, [
            ('country_name', country_name),
            ('notes', notes)], on_success_msg=f"Inserted country '{country_name}'")

    def insert_consequence(self, consequence_name: str, description: str, notes: str = None) -> None:
        """
        Insert consequence

        :param consequence_name: Name of the attack consequence
        :param description: Description of the attack consequence
        :param notes: optional notes
        """
        self._insert(Data.CONSEQUENCE, [
            ('consequence_name', consequence_name),
            ('description', description),
            ('notes', notes)], on_success_msg=f"Inserted consequence '{consequence_name}'")

    def insert_technical_impact(self, impact_name: str, notes: str = None) -> None:
        """
        Insert technical_impact

        :param impact_name: Name of the technical_impact
        :param notes: optional notes
        """
        self._insert(Data.TECHNICAL_IMPACT, [
            ('impact_name', impact_name),
            ('notes', notes)], on_success_msg=f"Inserted technical_impact '{impact_name}'")

    def insert_threat_actor_type(self, type_name: str, description: str, notes: str = None) -> None:
        """
        Insert threat_actor_type

        :param type_name: Name of the attack threat_actor_type
        :param description: Description of the attack threat_actor_type
        :param notes: optional notes
        """
        self._insert(Data.THREAT_ACTOR_TYPE, [
            ('threat_actor_type_name', type_name),
            ('description', description),
            ('notes', notes)], on_success_msg=f"Inserted threat_actor_type '{type_name}'")

    def insert_threat_actor(self, actor_name: str, ta_type: str, description: str, sources: List[str],
                            notes: str = None) -> None:
        """
        Insert threat_actor

        :param actor_name: Name of the attack threat_actor
        :param ta_type: threat_actor_type, ie botnet, ransomware, etc
        :param description: Description of the threat_actor
        :param sources: List of url sources of data
        :param notes: optional notes
        """
        self._insert(Data.THREAT_ACTOR, [
            ('actor_name', actor_name),
            ('type', ta_type),
            ('description', description),
            ('sources', ', '.join(sources)),
            ('notes', notes)], on_success_msg=f"Inserted threat_actor '{actor_name}'")

    def insert_threat_group(self, group_name: str, description: str, sources: List[str], notes: str = None) -> None:
        """
        Insert threat_group
    
        :param group_name: Name of the threat_group
        :param description: Description of the threat_group
        :param sources: List of url sources of data
        :param notes: optional notes
        """
        self._insert(Data.THREAT_GROUP, [
            ('group_name', group_name),
            ('description', description),
            ('sources', ', '.join(sources)),
            ('notes', notes)], on_success_msg=f"Inserted threat_group '{group_name}'")

    def insert_cve(self, cve_name: str, description: str, sources: List[str], notes: str = None) -> None:
        """
        Insert cve

        :param cve_name: Name of the cve
        :param description: Description of the cve
        :param sources: List of url sources of data
        :param notes: optional notes
        """
        self._insert(Data.CVE, [
            ('cve_name', cve_name),
            ('description', description),
            ('sources', ', '.join(sources)),
            ('notes', notes)], on_success_msg=f"Inserted cve '{cve_name}'")

    def insert_cwe(self, cwe_name: str, status: str, description: str, sources: List[str], notes: str = None) -> None:
        """
        Insert cwe

        :param cwe_name: Name of the cwe
        :param status: MITRE status of using this cwe
        :param description: Description of the cwe
        :param sources: List of url sources of data
        :param notes: optional notes
        """
        cwe_regex = re.compile('CWE-[0-9]{2,3}')
        if not cwe_regex.match(cwe_name):
            logger.warn(f"'{cwe_name}' is an invalid CWE, not inserting")
            return
        self._insert(Data.CVE, [
            ('cwe_name', cwe_name),
            ('status', status),
            ('description', description),
            ('sources', ', '.join(sources)),
            ('notes', notes)], on_success_msg=f"Inserted cwe '{cwe_name}'")

    #
    # Coding Associate
    #
    def associate_concept_code_tag(self, concept_name: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.CONCEPT__CODE_TAG, [
            ('concept_name', concept_name),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_category_concept(self, category_name: str, concept_name: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.CATEGORY__CONCEPT, [
            ('category_name', category_name),
            ('concept_name', concept_name),
            ('sources', ', '.join(sources))
        ])

    def associate_property_category(self, property_name: str, category_name: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.PROPERTY__CATEGORY, [
            ('property_name', property_name),
            ('category_name', category_name),
            ('sources', ', '.join(sources))
        ])

    def associate_theory_property(self, theory_name: str, property_name: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.THEORY_PROPERTY, [
            ('theory_name', theory_name),
            ('property_name', property_name),
            ('sources', ', '.join(sources))
        ])

    def associate_campaign_code_tag(self, campaign_name: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.CAMPAIGN__CODE_TAG, [
            ('campaign_name', campaign_name),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_consequence_code_tag(self, consequence_name: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.CONSEQUENCE__CODE_TAG, [
            ('consequence_name', consequence_name),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_country_code_tag(self, country_name: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.COUNTRY__CODE_TAG, [
            ('country_name', country_name),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_cve_code_tag(self, cve_id: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.CVE__CODE_TAG, [
            ('cve_id', cve_id),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_cwe_code_tag(self, cwe_id: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.CWE__CODE_TAG, [
            ('cwe_id', cwe_id),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_technical_impact_code_tag(self, technical_impact: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.TECHNICAL_IMPACT__CODE_TAG, [
            ('technical_impact', technical_impact),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_actor_code_tag(self, actor_name: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.THREAT_ACTOR__CODE_TAG, [
            ('actor_name', actor_name),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_code_tag(self, group_name: str, code_tag: str, sources: List[str]) -> None:
        self._insert(CodeAssociation.THREAT_GROUP__CODE_TAG, [
            ('group_name', group_name),
            ('code_tag', code_tag),
            ('sources', ', '.join(sources))
        ])

    #
    # Data Associate
    #
    def associate_campaign_country(self, campaign_name: str, country_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.CAMPAIGN__COUNTRY, [
            ('campaign_name', campaign_name),
            ('country_name', country_name),
            ('sources', ', '.join(sources))
        ])

    def associate_campaign_consequence(self, campaign_name: str, consequence_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.CAMPAIGN__CONSEQUENCE, [
            ('campaign_name', campaign_name),
            ('consequence_name', consequence_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_actor_campaign(self, actor_name: str, campaign_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_ACTOR__CAMPAIGN, [
            ('actor_name', actor_name),
            ('campaign_name', campaign_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_actor_country(self, actor_name: str, country_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_ACTOR__COUNTRY, [
            ('actor_name', actor_name),
            ('country_name', country_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_actor_consequence(self, actor_name: str, consequence_name: str,
                                           sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_ACTOR__CONSEQUENCE, [
            ('actor_name', actor_name),
            ('consequence_name', consequence_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_actor_cve(self, actor_name: str, cve_id: str, sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_ACTOR__CVE, [
            ('actor_name', actor_name),
            ('cve_id', cve_id),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_campaign(self, group_name: str, campaign_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_GROUP__CAMPAIGN, [
            ('group_name', group_name),
            ('campaign_name', campaign_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_country(self, group_name: str, country_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_GROUP__COUNTRY, [
            ('group_name', group_name),
            ('country_name', country_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_consequence(self, group_name: str, consequence_name: str,
                                           sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_GROUP__CONSEQUENCE, [
            ('group_name', group_name),
            ('consequence_name', consequence_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_cve(self, group_name: str, cve_id: str, sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_GROUP__CVE, [
            ('group_name', group_name),
            ('cve_id', cve_id),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_threat_actor(self, group_name: str, actor_name: str,
                                            sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_GROUP__THREAT_ACTOR, [
            ('group_name', group_name),
            ('actor_name', actor_name),
            ('sources', ', '.join(sources))
        ])

    def associate_threat_group_threat_group(self, group_name: str, group_alias: str,
                                            sources: List[str]) -> None:
        self._insert(DataAssociation.THREAT_GROUP__THREAT_GROUP, [
            ('group_name', group_name),
            ('group_alias', group_alias),
            ('sources', ', '.join(sources))
        ])

    def associate_cve_cwe(self, cve_id: str, cwe_id: str, sources: List[str]) -> None:
        self._insert(DataAssociation.CVE__CWE, [
            ('cve_id', cve_id),
            ('cwe_id', cwe_id),
            ('sources', ', '.join(sources))
        ])

    def associate_cve_consequence(self, cve_id: str, consequence_name: str, sources: List[str]) -> None:
        self._insert(DataAssociation.CVE__CONSEQUENCE, [
            ('cve_id', cve_id),
            ('consequence_name', consequence_name),
            ('sources', ', '.join(sources))
        ])

    def associate_cwe_technical_impact(self, cwe_id: str, technical_impact: str, sources: List[str]) -> None:
        self._insert(DataAssociation.CWE__TECHNICAL_IMPACT, [
            ('cwe_id', cwe_id),
            ('technical_impact', technical_impact),
            ('sources', ', '.join(sources))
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

