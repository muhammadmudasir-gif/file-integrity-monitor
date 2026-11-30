module.exports = async function ({ window, document, $, $$, click, wait, test, assert }) {
  const E = window.FimEngine;
  // Compare across realms (jsdom arrays are not Node arrays).
  const eq = (a, b, m) => assert.strictEqual(JSON.stringify(a), JSON.stringify(b), m || "values differ");

  await test("page loads with an empty state and disabled compare", async () => {
    assert.ok(document.querySelector("#out").textContent.includes("Nothing compared yet"));
    assert.strictEqual($("#compare").disabled, true);
  });

  await test("sample report shows the four change types", async () => {
    click($("#sample"));
    const rows = $$("#out tbody tr").map(r => r.textContent);
    assert.ok(rows.some(r => r.includes("MODIFIED") && r.includes("assets/logo.png")), "modified row");
    assert.ok(rows.some(r => r.includes("ADDED") && r.includes("backdoor.php")), "added row");
    assert.ok(rows.some(r => r.includes("DELETED") && r.includes("notes/todo.md")), "deleted row");
    assert.ok(rows.some(r => r.includes("MOVED") && r.includes("utils.js") && r.includes("main.js")), "moved row");
    assert.strictEqual($$("#out tbody tr").length, 4);
  });

  await test("verdict counts every change and flags integrity as broken", async () => {
    const v = $("#out .verdict").textContent;
    assert.ok(v.includes("4 changes"), "count: " + v);
    assert.ok(v.includes("integrity broken"));
    assert.ok($("#out .pill").className.includes("bad"));
  });

  await test("sample enables compare and populates both slots", async () => {
    assert.strictEqual($("#compare").disabled, false);
    assert.ok($("#stateA").textContent.includes("5 files"));
    assert.ok($("#stateB").textContent.includes("5 files"));
    assert.ok($("#stateA").className.includes("ready"));
  });

  await test("comparing identical snapshots says all clear", async () => {
    const same = { "a.txt": { sha256: "x", size: 3, type: "file" } };
    window.FimEngine.compareMaps(same, same);
    const d = E.compareMaps(same, same);
    assert.strictEqual(E.summarize(d), 0);
  });

  await test("reset clears everything", async () => {
    click($("#reset"));
    assert.strictEqual($("#compare").disabled, true);
    assert.ok(document.querySelector("#out").textContent.includes("Nothing compared yet"));
    assert.ok($("#stateA").textContent.includes("No baseline"));
    assert.strictEqual($$("#out tbody tr").length, 0);
  });

  await test("diff engine: rename with identical content is a move", async () => {
    const d = E.compareMaps({ "old.txt": { sha256: "h", size: 9, type: "file" } }, { "new.txt": { sha256: "h", size: 9, type: "file" } });
    eq(d.moved, [{ from: "old.txt", to: "new.txt" }]);
    eq(d.added, []); eq(d.deleted, []);
  });

  await test("diff engine: same size, different hash is modified", async () => {
    const d = E.compareMaps({ "a": { sha256: "1", size: 4, type: "file" } }, { "a": { sha256: "2", size: 4, type: "file" } });
    eq(d.modified, ["a"]);
  });

  await test("diff engine: empty files are never paired as moves", async () => {
    const d = E.compareMaps({ "a": { sha256: "e", size: 0, type: "file" } }, { "b": { sha256: "e", size: 0, type: "file" } });
    eq(d.moved, []);
    eq(d.added, ["b"]);
    eq(d.deleted, ["a"]);
  });

  await test("SHA-256 matches the known digest of an empty file", async () => {
    const h = await E.hashBytes(new ArrayBuffer(0));
    assert.strictEqual(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  await test("SHA-256 matches the known digest of 'abc'", async () => {
    const buf = new TextEncoder().encode("abc").buffer;
    assert.strictEqual(await E.hashBytes(buf), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  });

  await test("a malicious file path is rendered as text, never executed as HTML", async () => {
    const evil = '<img src=x onerror="window.__pwned=1">.txt';
    const diff = { modified: [], added: [evil], deleted: [], moved: [] };
    window.__fimRender(diff, "escape test");
    assert.strictEqual(document.querySelectorAll("#out img").length, 0, "no img element injected");
    assert.strictEqual(window.__pwned, undefined, "no script executed");
    const cell = $("#out tbody tr td.path");
    assert.ok(cell.textContent.includes("<img"), "path shown literally");
  });

  await test("a malicious path in a MOVED row is also escaped", async () => {
    const diff = { modified: [], added: [], deleted: [], moved: [{ from: "<b>x</b>", to: "<script>bad()</script>" }] };
    window.__fimRender(diff, "escape test 2");
    assert.strictEqual(document.querySelectorAll("#out b").length, 0);
    assert.strictEqual(document.querySelectorAll("#out script").length, 0);
    assert.ok($("#out tbody").textContent.includes("<script>bad()</script>"));
  });
};
