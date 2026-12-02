"""Authenticated local lab facade. Never expose raw store or Cases to remote users."""
from lightshield.cases import Cases
from lightshield.identity import ROLES
from lightshield.export import package

class Portal:
    def __init__(self,identity):
        self.identity=identity
        self._store=identity.store
        self._cases=Cases(self._store)

    def report(self,token):
        self.identity.actor(token,ROLES)
        return self._store.report()

    def list_cases(self,token):
        return self._cases.list(self.identity.actor(token,ROLES))

    def open_case(self,token,alert):
        return self._cases.open(self.identity.actor(token,{"ANALYST"}),alert)

    def review_case(self,token,case):
        return self._cases.review(self.identity.actor(token,{"SUPERVISOR"}),case)

    def close_case(self,token,case):
        return self._cases.close(self.identity.actor(token,{"SUPERVISOR"}),case)

    def export(self,token,key):
        return package(self._store,self.identity.actor(token,{"AUDITOR"}),key)
