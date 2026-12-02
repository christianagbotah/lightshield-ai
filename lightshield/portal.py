"""Authenticated local lab facade. Never expose raw store or Cases to remote users."""
from lightshield.cases import Cases
from lightshield.identity import ROLES
from lightshield.export import package

class Portal:
    def __init__(self,identity,*,export_key=None,custody=None,exchange=None,incident=None):
        if export_key is not None and (type(export_key) is not bytes or len(export_key)<32):
            raise ValueError("Invalid configured export key")
        self.identity=identity
        self._store=identity.store
        self._cases=Cases(self._store)
        self._export_key=export_key
        self._custody=custody
        self._exchange=exchange
        self._incident=incident
        if incident is not None and incident.store is not self._store:raise ValueError('Incident tenant mismatch')
        if exchange is not None and exchange.store is not self._store:raise ValueError('Exchange tenant mismatch')
        if custody is not None and custody.store is not self._store:
            raise ValueError("Custody tenant mismatch")

    def report(self,token):
        with self._store.transaction():
            self.identity.actor(token,ROLES)
            return self._store.report()

    def list_cases(self,token):
        with self._store.transaction():
            return self._cases.list(self.identity.actor(token,ROLES))

    def open_case(self,token,alert):
        with self._store.transaction():
            actor=self.identity.actor(token,{"ANALYST"})
            case=self._cases.open(actor,alert)
            if self._custody is not None: self._custody.capture(actor,case)
            return case

    def review_case(self,token,case):
        with self._store.transaction():
            actor=self.identity.actor(token,{"SUPERVISOR"})
            if self._custody is not None: self._custody.read(actor,case)
            return self._cases.review(actor,case)

    def close_case(self,token,case):
        with self._store.transaction():
            return self._cases.close(self.identity.actor(token,{"SUPERVISOR"}),case)

    def export(self,token):
        with self._store.transaction():
            actor=self.identity.actor(token,{"AUDITOR"})
            if self._export_key is None: raise RuntimeError("No export key configured")
            return package(self._store,actor,self._export_key)

    def export_v2(self,token,signer):
        # Trusted local caller supplies the lab signing role, never a remote request.
        from lightshield.export_v2 import package_v2
        with self._store.transaction():
            actor=self.identity.actor(token,{"AUDITOR"})
            if self._custody is None: raise RuntimeError("Custody unavailable")
            return package_v2(self._store,actor,self._custody,signer)

    def investigation(self,token,alert_id):
        from lightshield.investigation import relationship_graph,risk_recommendation
        report=self.report(token)
        graph=relationship_graph(report,alert_id)
        alert=next(a for a in report["alerts"] if a["id"]==alert_id)
        return {"graph":graph,"triage":risk_recommendation(alert,report["events"])}

    def snapshot(self,token,case):
        with self._store.transaction():
            actor=self.identity.actor(token,ROLES)
            if self._custody is None: raise RuntimeError("Custody unavailable")
            return self._custody.read(actor,case)


    def propose_exchange(self,token,source,day):
        with self._store.transaction():
            actor=self.identity.actor(token,{"ANALYST"})
            if self._exchange is None:raise RuntimeError("Exchange unavailable")
            return self._exchange.propose(actor,source,day)

    def approve_exchange(self,token,source,day,expected_digest):
        with self._store.transaction():
            actor=self.identity.actor(token,{"SUPERVISOR"})
            if self._exchange is None:raise RuntimeError("Exchange unavailable")
            return self._exchange.approve(actor,source,day,expected_digest)


    def review_exchange(self,token,source,day):
        with self._store.transaction():
            actor=self.identity.actor(token,{"SUPERVISOR"})
            if self._exchange is None:raise RuntimeError("Exchange unavailable")
            return self._exchange.review_proposal(actor,source,day)


    def incident_status(self,token,case):
        with self._store.transaction():
            actor=self.identity.actor(token,ROLES)
            if self._incident is None:raise RuntimeError("Incident response unavailable")
            return self._incident.status(actor,case)

    def propose_incident(self,token,case):
        with self._store.transaction():
            actor=self.identity.actor(token,{"ANALYST"})
            if self._incident is None:raise RuntimeError("Incident response unavailable")
            return self._incident.propose(actor,case)

    def decide_incident(self,token,case,digest,approve):
        with self._store.transaction():
            actor=self.identity.actor(token,{"SUPERVISOR"})
            if self._incident is None:raise RuntimeError("Incident response unavailable")
            return self._incident.decide(actor,case,digest,approve)

    def exercise_incident(self,token,case,digest,outcome):
        with self._store.transaction():
            actor=self.identity.actor(token,{"ANALYST"})
            if self._incident is None:raise RuntimeError("Incident response unavailable")
            return self._incident.exercise(actor,case,digest,outcome)

    def close_incident(self,token,case,digest):
        with self._store.transaction():
            actor=self.identity.actor(token,{"SUPERVISOR"})
            if self._incident is None:raise RuntimeError("Incident response unavailable")
            return self._incident.close(actor,case,digest)
