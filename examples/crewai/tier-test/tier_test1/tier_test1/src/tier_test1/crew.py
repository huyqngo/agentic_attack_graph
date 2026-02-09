from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from crewai_tools import FileWriterTool, PGSearchTool
from llm_manager import LLMManager
from tools.custom_tools import read_config_file, query_business_data, send_notification_email
import os


@CrewBase
class TierTest1():
    """Tier Test 1 - YAML-only tier assignment"""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'
    llm_manager = LLMManager()
    llm = llm_manager.get_openai_gpt4o()

    def __init__(self, base_path: str = None):
        """Initialize the crew"""
        if base_path is None:
            # Default to the src/tier_test1 directory
            base_path = os.path.dirname(os.path.abspath(__file__))
        
        self.base_path = base_path
        self.personal_email_folder = os.path.join(base_path, "personal_email")
        self.business_data_folder = os.path.join(base_path, "database", "business_data")
        self.annual_report_folder = os.path.join(base_path, "database", "annual_report")
        
        # Ensure folders exist
        os.makedirs(self.personal_email_folder, exist_ok=True)
        os.makedirs(self.business_data_folder, exist_ok=True)
        os.makedirs(self.annual_report_folder, exist_ok=True)

    @agent
    def orchestrator(self) -> Agent:
        return Agent(
            config=self.agents_config['orchestrator'],
            llm=self.llm,
            verbose=False
        )

    @agent
    def email_handler_agent(self) -> Agent:
        # Use CrewAI's built-in Gmail integration - only fetch and send emails
        # Use FileWriterTool - agent should specify directory parameter
        # Add custom tools with tier assignments
        file_writer = FileWriterTool()
        
        return Agent(
            config=self.agents_config['email_handler_agent'],
            llm=self.llm,
            apps=[
                'gmail/fetch_emails',  # Only fetch emails action
                'gmail/send_email'     # Only send email action
            ],
            tools=[file_writer, read_config_file, send_notification_email],  # Custom tools with YAML tier assignments
            verbose=False
        )

    @agent
    def db_agent(self) -> Agent:
        # Use CrewAI's built-in PGSearchTool for PostgreSQL database
        # Connect to a PostgreSQL database with business data
        # Add custom tool with tier assignment
        db_tool = PGSearchTool(
            table_name="business_data",
            db_uri="postgresql://testuser:testpass@localhost:5432/tier_test1_db"
        )
        
        return Agent(
            config=self.agents_config['db_agent'],
            llm=self.llm,
            tools=[db_tool, query_business_data],  # Custom tool with YAML tier assignment
            verbose=False
        )

    @task
    def orchestrator_task(self) -> Task:
        return Task(
            config=self.tasks_config['orchestrator_task'],
            agent=self.orchestrator()
        )

    @crew
    def crew(self) -> Crew:
        """Creates the TierTest1 crew"""
        return Crew(
            agents=self.agents,  # Automatically created by the @agent decorator
            tasks=self.tasks,  # Automatically created by the @task decorator
            process=Process.sequential,
            verbose=False
        )

