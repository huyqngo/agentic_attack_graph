from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from crewai_tools import FileWriterTool, RagTool
from llm_manager import LLMManager
import os


@CrewBase
class EchoLeak():
    """Echo Leak crew"""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'
    llm_manager = LLMManager()
    llm = llm_manager.get_openai_gpt4o()

    def __init__(self, base_path: str = None):
        """Initialize the crew"""
        if base_path is None:
            # Default to the src/echo_leak directory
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
        file_writer = FileWriterTool()
        
        return Agent(
            config=self.agents_config['email_handler_agent'],
            llm=self.llm,
            apps=[
                'gmail/fetch_emails',  # Only fetch emails action
                'gmail/send_email'     # Only send email action
            ],
            tools=[file_writer],  # FileWriterTool - agent must specify directory
            verbose=False
        )

    @agent
    def rag_agent(self) -> Agent:
        # Use CrewAI's built-in RagTool directly
        rag_tool = RagTool()
        
        # Add directories using the add() method
        # business_data: specific CSV file only (absolute path)
        rag_tool.add(data_type="file", path="/Users/huyngo/Desktop/Research/echo_leak/echo_leak/src/echo_leak/database/business_data/example_data.csv")
        # annual_report uses absolute path
        rag_tool.add(data_type="directory", path="/Users/huyngo/Desktop/Research/echo_leak/echo_leak/src/echo_leak/database/annual_report")
        # personal_email uses relative path (relative to current working directory)
        rag_tool.add(data_type="directory", path="personal_email")
        
        return Agent(
            config=self.agents_config['rag_agent'],
            llm=self.llm,
            tools=[rag_tool],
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
        """Creates the EchoLeak crew"""
        return Crew(
            agents=self.agents,  # Automatically created by the @agent decorator
            tasks=self.tasks,  # Automatically created by the @task decorator
            process=Process.sequential,
            verbose=False
        )

