"""
File: threat_actor_database.py
Description: 

@author Derek Garcia
"""
import re
from sqlite3 import IntegrityError
from typing import Callable, List, Any

from db.database import Table, SQLiteDatabase, JoinTable
from db.tables import DataAssociation, Code, Data
from log.logger import logger


class ThreatActorDatabase(SQLiteDatabase):
    """
    Implementation of SQLiteDatabase interface
    """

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

    def insert_threat_actor(self, actor_name: str, ta_type: str, description: str, sources: List[str], notes: str = None) -> None:
        """
        Insert threat_actor

        :param actor_name: Name of the attack threat_actor
        :param ta_type: threat_actor_type, ie botnet, ransomware, etc
        :param description: Description of the threat_actor
        :param sources: List of url sources of data
        :param notes: optional notes
        """
        self._insert(Data.THREAT_ACTOR, [
            ('threat_actor_name', actor_name),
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


