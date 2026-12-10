"""In-memory assessment simulation; no external API."""
from uuid import uuid4
from copy import deepcopy
from adapters.greenbone.simulated import SimulatedGreenbone

class SimulatedAssessment:
    def __init__(self, resources):
        if type(resources) is not SimulatedGreenbone:
            raise ValueError('Simulation resources required')
        self.resources = resources
        self.reports = {}
        self.calls = []
        self.failure = None

    def inventory(self):
        return self.resources.inventory()

    def start(self, task_id):
        task = next(t for t in self.resources._inventory['tasks'] if t['id'] == task_id)
        if task['trashed'] or task['status'] not in ('new','done','stopped','interrupted'):
            raise ValueError('Task unavailable')
        self.calls.append(task_id)
        failure, self.failure = self.failure, None
        report = str(uuid4())
        task['status'] = 'running'
        self.reports[report] = dict(task_id=task_id, status='running')
        if failure == 'lost':
            raise RuntimeError('Simulated lost response')
        if failure == 'mismatch':
            self.reports[report]['task_id'] = str(uuid4())
        return report

    def report(self, report_id):
        return deepcopy(self.reports.get(report_id))

    def complete(self, report_id):
        report = self.reports[report_id]
        task = next(t for t in self.resources._inventory['tasks'] if t['id'] == report['task_id'])
        task['status'] = report['status'] = 'done'
