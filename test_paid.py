import paid


def rv(uid, state="APPROVED", assoc="NONE", typ="User"):
    return {"user": {"id": uid, "type": typ}, "state": state, "author_association": assoc}


def test_new_reviewers():
    got = paid.new_reviewers([rv(50), rv(150), rv(160, "COMMENTED"), rv(160), rv(170, "COMMENTED"), rv(100), rv(180, assoc="MEMBER"),
                              rv(190, typ="Bot"), {"user": None, "state": "APPROVED", "author_association": "NONE"}], author_id=100, cut=100)
    assert got == {150: True, 160: True, 170: False}


def test_mutual():
    assert paid.mutual([(1, 2), (2, 1), (1, 3), (4, 4)]) == {(1, 2)}


def test_list():
    assert "elizaos/eliza" in paid.PAID and len(paid.PAID) == 13


if __name__ == "__main__":
    test_new_reviewers(); test_mutual(); test_list(); print("ok")
