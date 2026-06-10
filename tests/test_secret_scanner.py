from supplyshield.analyzers.secret.secret_scanner import SecretScanner


def test_secret_scanner_masks_detected_value(tmp_path):
    secret = "AKIA1234567890ABCDEF"
    path = tmp_path / ".env"
    path.write_text(f"AWS_ACCESS_KEY_ID={secret}\n", encoding="utf-8")

    findings = SecretScanner().scan_file(path, tmp_path)

    assert findings[0].type == "AWS_ACCESS_KEY"
    assert findings[0].masked_value == "AKIA************CDEF"
    assert secret not in findings[0].model_dump_json()
    assert len(findings) == 1
