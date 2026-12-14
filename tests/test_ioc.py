from soc_toolkit.ioc import Ioc, IocType, classify, extract_iocs, refang


def test_refang_common_styles():
    assert refang("hxxps://evil[.]com/a") == "https://evil.com/a"
    assert refang("evil(.)com") == "evil.com"
    assert refang("user[@]evil[dot]com") == "user@evil.com"
    assert refang("10.0.0[.]1") == "10.0.0.1"


def test_extract_mixed_text_deduplicates_and_keeps_order():
    text = (
        "Phish from bad@phish.example linking hxxp://phish[.]example/login and 185.220.101[.]47. "
        "Again 185.220.101.47. Payload hash 44D88612FEA8A8F36DE82E1278ABB02F"
    )
    iocs = extract_iocs(text)
    assert iocs == [
        Ioc("http://phish.example/login", IocType.URL),
        Ioc("bad@phish.example", IocType.EMAIL),
        Ioc("185.220.101.47", IocType.IPV4),
        Ioc("44d88612fea8a8f36de82e1278abb02f", IocType.MD5),
    ]


def test_file_names_are_not_domains():
    iocs = extract_iocs("User opened invoice.pdf and ran update.exe from evil-cdn.net")
    assert iocs == [Ioc("evil-cdn.net", IocType.DOMAIN)]


def test_invalid_ip_is_ignored():
    assert extract_iocs("version 999.1.2.3 is not an IP") == []


def test_hash_lengths():
    assert classify("a" * 32) is IocType.MD5
    assert classify("a" * 40) is IocType.SHA1
    assert classify("a" * 64) is IocType.SHA256


def test_private_ip_is_internal():
    assert Ioc("10.1.2.3", IocType.IPV4).is_internal
    assert Ioc("192.168.1.1", IocType.IPV4).is_internal
    assert not Ioc("8.8.8.8", IocType.IPV4).is_internal
    assert not Ioc("evil.com", IocType.DOMAIN).is_internal
