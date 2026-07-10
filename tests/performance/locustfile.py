from locust import HttpUser, task, between

class TrustEngineUser(HttpUser):
    wait_time = between(1, 2)
    
    @task
    def evaluate_request(self):
        payload = {
            "path": "/hr/employees",
            "source_ip": "192.168.1.100",
            "authorization": "Bearer dummy.token.payload"
        }
        self.client.post("/evaluate", json=payload)

    @task
    def health_check(self):
        self.client.get("/health")
