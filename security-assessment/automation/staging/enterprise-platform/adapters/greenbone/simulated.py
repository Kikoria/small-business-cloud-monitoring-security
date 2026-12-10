"""In-memory simulation only. No network or external API support."""
from copy import deepcopy
from uuid import uuid4


class SimulatedGreenbone:
    def __init__(self, inventory, clock):
        self._inventory = deepcopy(inventory)
        self.clock = clock
        self.calls = []
        self.failure = None

    def inventory(self):
        result = deepcopy(self._inventory)
        result['observed_at'] = self.clock()
        return result

    def create(self, kind, name, specification):
        if kind not in ('target', 'task'):
            raise ValueError('Invalid resource kind')
        self.calls.append((kind, name))
        failure = self.failure
        self.failure = None
        if failure == 'reject':
            raise RuntimeError('Simulated rejection')
        resource = dict(deepcopy(specification), id=str(uuid4()), name=name, trashed=False)
        if kind == 'task':
            resource['status'] = 'new'
        if failure == 'mismatch':
            resource['name'] += '-unexpected'
        self._inventory[kind + 's'].append(resource)
        if failure == 'lost':
            raise RuntimeError('Simulated lost response')
        return resource['id']
