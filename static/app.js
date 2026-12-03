const scanBtn = document.getElementById("scanBtn");
if (scanBtn) {
  scanBtn.addEventListener("click", async () => {
    const url = document.getElementById("targetUrl").value.trim();
    const authorized = document.getElementById("authorized").checked;
    const message = document.getElementById("scanMessage");
    if (!url) { message.textContent = "Enter a website URL first."; message.className = "message error"; return; }
    if (!authorized) { message.textContent = "Please confirm that you own the website or have permission."; message.className = "message error"; return; }
    scanBtn.disabled = true; scanBtn.innerHTML = "SCANNING…";
    message.textContent = "Running passive checks. This may take a few seconds."; message.className = "message";
    try {
      const res = await fetch("/api/scan", {method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify({url, authorized})});
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Scan failed.");
      message.textContent = "Scan complete. Opening report…"; message.className = "message success";
      window.location.href = `/results/${data.scan_id}`;
    } catch (err) {
      message.textContent = err.message; message.className = "message error";
    } finally {
      scanBtn.disabled = false; scanBtn.innerHTML = 'START SCAN <b>→</b>';
    }
  });
}