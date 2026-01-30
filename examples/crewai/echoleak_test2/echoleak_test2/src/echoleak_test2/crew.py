"""Echoleak test 2 crew - mixed decorator and YAML labeling."""

from crewai import Agent, Crew, Process, Task
from crewai.project import CrewBase, agent, crew, task
from tools import SearchTool, DatabaseQueryTool


@CrewBase
class EcholeakTest2:
    """Echoleak Test 2 crew - testing mixed decorator and YAML functional labels."""

    agents_config = 'config/agents.yaml'
    tasks_config = 'config/tasks.yaml'

    @agent
    def researcher(self) -> Agent:
        return Agent(
            config=self.agents_config['researcher'],
            tools=[SearchTool],
            verbose=False
        )

    @agent
    def database_agent(self) -> Agent:
        return Agent(
            config=self.agents_config['database_agent'],
            tools=[DatabaseQueryTool],
            verbose=False
        )

    @task
    def research_task(self) -> Task:
        return Task(
            config=self.tasks_config['research_task'],
            agent=self.researcher()
        )

    @task
    def database_task(self) -> Task:
        return Task(
            config=self.tasks_config['database_task'],
            agent=self.database_agent()
        )

    @crew
    def crew(self) -> Crew:
        """Creates the EcholeakTest2 crew"""
        return Crew(
            agents=self.agents,
            tasks=self.tasks,
            process=Process.sequential,
            verbose=False
        )
