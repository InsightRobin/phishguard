import pytest

from phishguard import dataset
from phishguard.app import create_app
from phishguard.model import train


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("app")
    data = dataset.save_csv(dataset.generate(n=1000, seed=3), tmp / "data.csv")
    model = tmp / "model.joblib"
    train(data, model)
    app = create_app(str(model))
    app.config["TESTING"] = True
    return app.test_client()


def test_index_page(client):
    res = client.get("/")
    assert res.status_code == 200
    assert b"PhishGuard" in res.data
    assert res.headers["X-Frame-Options"] == "DENY"
    assert "Content-Security-Policy" in res.headers


def test_health(client):
    assert client.get("/api/health").get_json()["status"] == "ok"


def test_check_endpoint(client):
    res = client.post("/api/check", json={"url": "http://apple.com@login-verify.xyz/account"})
    body = res.get_json()
    assert res.status_code == 200
    assert {"verdict", "risk_score", "reasons", "details"} <= body.keys()


def test_check_rejects_bad_input(client):
    assert client.post("/api/check", json={"url": ""}).status_code == 400
    assert client.post("/api/check", json={"url": 123}).status_code == 400
    assert client.post("/api/check", data="not json").status_code == 400


def test_batch_endpoint(client):
    res = client.post("/api/batch", json={"urls": ["https://github.com", "http://10.0.0.1/paypal"]})
    assert res.status_code == 200
    assert len(res.get_json()["results"]) == 2


def test_batch_limit(client):
    res = client.post("/api/batch", json={"urls": ["https://a.com"] * 51})
    assert res.status_code == 400


def test_model_info(client):
    body = client.get("/api/model").get_json()
    assert "accuracy" in body and "report" not in body
