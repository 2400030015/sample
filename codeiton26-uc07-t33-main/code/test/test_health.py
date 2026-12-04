def test_health_endpoint(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.json() == {"status": "ok"}


def test_dashboard_and_upload_pages_render(client):
    assert client.get("/").status_code == 200
    assert client.get("/upload").status_code == 200
    assert client.get("/api/summary").status_code == 200
