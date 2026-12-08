import pytest

from phishguard import dataset
from phishguard.model import predict, train, verdict


@pytest.fixture(scope="session")
def model_path(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("model")
    data = dataset.save_csv(dataset.generate(n=1500, seed=7), tmp / "data.csv")
    path = tmp / "model.joblib"
    train(data, path)
    return path


def test_training_metrics(tmp_path):
    data = dataset.save_csv(dataset.generate(n=800, seed=1), tmp_path / "d.csv")
    metrics = train(data, tmp_path / "m.joblib")
    assert metrics["accuracy"] > 0.85
    assert metrics["roc_auc"] > 0.9
    assert (tmp_path / "m.metrics.json").exists()


def test_obvious_phishing_flagged(model_path):
    r = predict("http://192.168.4.20:8080/paypal/verify-account.html", model_path)
    assert r["verdict"] in {"phishing", "suspicious"}
    assert r["risk_score"] >= 40
    assert any(x["feature"] == "has_ip_host" for x in r["reasons"])


def test_legit_url_safe(model_path):
    r = predict("https://www.bbc.co.uk/news", model_path)
    assert r["verdict"] == "safe"


def test_empty_and_huge_rejected(model_path):
    with pytest.raises(ValueError):
        predict("   ", model_path)
    with pytest.raises(ValueError):
        predict("http://x.com/" + "a" * 3000, model_path)


@pytest.mark.parametrize("p, expected", [(0.9, "phishing"), (0.5, "suspicious"), (0.1, "safe")])
def test_verdict_bands(p, expected):
    assert verdict(p) == expected


def test_load_csv_text_labels(tmp_path):
    f = tmp_path / "x.csv"
    f.write_text("url,type\nhttp://a.com,benign\nhttp://b.xyz,phishing\nhttp://c.com,unknown\n")
    urls, labels = dataset.load_csv(f, label_col="type")
    assert urls == ["http://a.com", "http://b.xyz"]
    assert labels == [0, 1]
