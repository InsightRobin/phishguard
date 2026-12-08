import json

from phishguard import dataset
from phishguard.cli import main
from phishguard.model import train


def _model(tmp_path):
    data = dataset.save_csv(dataset.generate(n=800, seed=5), tmp_path / "d.csv")
    path = tmp_path / "m.joblib"
    train(data, path)
    return str(path)


def test_check_json(tmp_path, capsys):
    model = _model(tmp_path)
    main(["--model", model, "check", "https://github.com", "--json"])
    out = json.loads(capsys.readouterr().out)
    assert out["verdict"] == "safe"


def test_batch(tmp_path, capsys):
    model = _model(tmp_path)
    f = tmp_path / "urls.txt"
    f.write_text("# comment\nhttps://github.com\nhttp://10.1.1.1:8080/paypal/login\n")
    assert main(["--model", model, "batch", str(f)]) == 0
    assert "flagged" in capsys.readouterr().out


def test_missing_file_returns_error(tmp_path):
    assert main(["--model", _model(tmp_path), "batch", str(tmp_path / "nope.txt")]) == 2
