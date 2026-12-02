document.addEventListener("DOMContentLoaded", () => {
    const searchInput = document.getElementById("recipientSearch");
    const resultsBox = document.getElementById("recipientResults");
    const recipientIdInput = document.getElementById("recipientId");
    const selectedLabel = document.getElementById("selectedRecipientLabel");
    if (!searchInput || !resultsBox || !recipientIdInput) return;

    let timer = null;
    searchInput.addEventListener("input", () => {
        clearTimeout(timer);
        const q = searchInput.value.trim();
        resultsBox.innerHTML = "";
        if (q.length < 2) return;

        timer = setTimeout(async () => {
            try {
                const resp = await fetch(`/sharing/users/search?q=${encodeURIComponent(q)}`);
                if (!resp.ok) return;
                const data = await resp.json();
                resultsBox.innerHTML = "";
                (data.users || []).forEach((u) => {
                    const btn = document.createElement("button");
                    btn.type = "button";
                    btn.className = "list-group-item list-group-item-action";
                    btn.textContent = `${u.username} (${u.full_name})`;
                    btn.addEventListener("click", () => {
                        recipientIdInput.value = u.id;
                        if (selectedLabel) {
                            selectedLabel.textContent = `Selected: ${u.username} (${u.full_name})`;
                        }
                        resultsBox.innerHTML = "";
                    });
                    resultsBox.appendChild(btn);
                });
            } catch (_err) {
                // Ignore transient network errors
            }
        }, 250);
    });
});
