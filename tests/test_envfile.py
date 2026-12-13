"""Declaration-file parsing rules (python-dotenv compatible)."""

from conftest import write


def parsed(engine, tmp_path, content):
    p = write(tmp_path, ".env.example", content)
    return engine.parse_env_file(p)


def keys(result):
    return set(result[0])


def test_basic_pair(engine, tmp_path):
    decls, malformed, dups = parsed(engine, tmp_path, "KEY=value\n")
    assert keys((decls, malformed, dups)) == {"KEY"}
    assert decls["KEY"]["line"] == 1


def test_blank_and_comment_lines_skipped(engine, tmp_path):
    decls, malformed, dups = parsed(
        engine, tmp_path, "\n# a comment\n   \nKEY=1\n")
    assert keys((decls, malformed, dups)) == {"KEY"}
    assert malformed == []


def test_export_prefix(engine, tmp_path):
    decls, _, _ = parsed(engine, tmp_path, "export KEY=1\n")
    assert keys((decls, None, None)) == {"KEY"}


def test_export_tab_prefix(engine, tmp_path):
    decls, _, _ = parsed(engine, tmp_path, "export\tKEY=1\n")
    assert keys((decls, None, None)) == {"KEY"}


def test_spaces_around_equals(engine, tmp_path):
    decls, malformed, _ = parsed(engine, tmp_path, "KEY = value\n")
    assert keys((decls, malformed, None)) == {"KEY"}
    assert malformed == []


def test_double_quotes_stripped(engine, tmp_path):
    decls, _, _ = parsed(engine, tmp_path, 'KEY="quoted value"\n')
    assert decls["KEY"]["empty"] is False


def test_single_quotes_stripped(engine, tmp_path):
    decls, _, _ = parsed(engine, tmp_path, "KEY='quoted value'\n")
    assert decls["KEY"]["empty"] is False


def test_inline_comment_stripped_unquoted(engine, tmp_path):
    decls, _, _ = parsed(engine, tmp_path, "KEY=value # my comment\n")
    assert decls["KEY"]["empty"] is False


def test_hash_inside_quotes_preserved(engine, tmp_path):
    decls, malformed, _ = parsed(
        engine, tmp_path, 'KEY="hash # inside"\n')
    assert malformed == []
    assert decls["KEY"]["empty"] is False


def test_empty_value(engine, tmp_path):
    decls, _, _ = parsed(engine, tmp_path, "KEY=\n")
    assert decls["KEY"]["empty"] is True


def test_value_with_equals(engine, tmp_path):
    decls, malformed, _ = parsed(
        engine, tmp_path, "DB=postgres://u:p@h:5432/d?opt=1\n")
    assert keys((decls, malformed, None)) == {"DB"}
    assert malformed == []


def test_malformed_no_equals(engine, tmp_path):
    _, malformed, _ = parsed(engine, tmp_path, "JUST_A_WORD\n")
    assert len(malformed) == 1
    assert "no '=' separator" in malformed[0][1]


def test_malformed_empty_key(engine, tmp_path):
    _, malformed, _ = parsed(engine, tmp_path, "=value\n")
    assert len(malformed) == 1
    assert "empty key" in malformed[0][1]


def test_malformed_key_with_space(engine, tmp_path):
    _, malformed, _ = parsed(engine, tmp_path, "MY KEY=1\n")
    assert len(malformed) == 1
    assert "invalid key" in malformed[0][1] or "[A-Za-z0-9_.-]" in \
        malformed[0][1]


def test_malformed_unterminated_quote(engine, tmp_path):
    _, malformed, _ = parsed(engine, tmp_path, 'KEY="unterminated\n')
    assert len(malformed) == 1
    assert "unterminated quote" in malformed[0][1]


def test_malformed_starting_digit(engine, tmp_path):
    _, malformed, _ = parsed(engine, tmp_path, "1KEY=1\n")
    assert len(malformed) == 1


def test_dotted_and_dashed_keys_accepted(engine, tmp_path):
    decls, malformed, _ = parsed(
        engine, tmp_path, "MY.KEY=1\nMY-KEY=2\n")
    assert keys((decls, malformed, None)) == {"MY.KEY", "MY-KEY"}
    assert malformed == []


def test_duplicate_keys(engine, tmp_path):
    decls, _, dups = parsed(engine, tmp_path, "KEY=1\nKEY=2\n")
    assert len(dups) == 1
    assert dups[0] == (2, "KEY", 1)
    assert decls["KEY"]["line"] == 2  # last wins


def test_line_numbers_are_one_based(engine, tmp_path):
    decls, _, _ = parsed(
        engine, tmp_path, "# header\n\nFIRST=1\nSECOND=2\n")
    assert decls["FIRST"]["line"] == 3
    assert decls["SECOND"]["line"] == 4


def test_placeholder_values_not_secret_shaped(engine, tmp_path):
    decls, _, _ = parsed(
        engine, tmp_path,
        "A=your-key-here\nB=CHANGE_ME\nC=<your token>\nD=example\n"
        "E=xxxxxxxx\nF=placeholder\n")
    assert all(d["real_secret"] is None for d in decls.values())


def test_token_shaped_values_flagged(engine, tmp_path):
    # concatenation-built so no contiguous token appears in this source
    openai = "sk-" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"
    github = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
    aws = "AKIA" + "ABCDEFGHIJKLMNOP"
    slack = "xoxb-" + "123456789-abcdefghijklmnop"
    decls, _, _ = parsed(
        engine, tmp_path,
        f"A={openai}\n"
        f"B={github}\n"
        f"C={aws}\n"
        f"D={slack}\n")
    assert decls["A"]["real_secret"] == "openai-style key"
    assert decls["B"]["real_secret"] == "github token"
    assert decls["C"]["real_secret"] == "aws access key id"
    assert decls["D"]["real_secret"] == "slack token"


def test_high_entropy_fallback(engine, tmp_path):
    decls, _, _ = parsed(
        engine, tmp_path,
        "ENTROPIC=aB3xY9zW2qL8mN4vC6tR5wK1jH7gF0dS\n")
    assert decls["ENTROPIC"]["real_secret"] == "high-entropy string"


def test_url_values_not_entropy_flagged(engine, tmp_path):
    decls, _, _ = parsed(
        engine, tmp_path,
        "URL=postgres://user:password@localhost:5432/dbname\n"
        "WEB=https://api.example.com/v1/aaaaaaaaaaaaaaaaaaaaaaaaaa\n")
    assert decls["URL"]["real_secret"] is None
    assert decls["WEB"]["real_secret"] is None


def test_private_key_block_flagged(engine, tmp_path):
    pem = "-----BEGIN " + "RSA " + "PRIVATE KEY" + "-----"
    decls, _, _ = parsed(
        engine, tmp_path, f"KEY={pem}\n")
    assert decls["KEY"]["real_secret"] == "private key block"


def test_unicode_key_is_malformed_not_crash(engine, tmp_path):
    decls, malformed, dups = parsed(engine, tmp_path,
                                    "SPACED-KEY-\u00e9=1\n")
    assert keys((decls, malformed, dups)) == set()
    assert len(malformed) == 1


def test_unicode_value_kept_as_data(engine, tmp_path):
    decls, malformed, _ = parsed(engine, tmp_path, "GREETING=h\u00e9llo\n")
    assert keys((decls, malformed, None)) == {"GREETING"}
    assert decls["GREETING"]["empty"] is False
