document.addEventListener("DOMContentLoaded", () => {
    document.querySelectorAll("form[data-loading-form]").forEach((form) => {
        form.addEventListener("submit", () => {
            const btn = form.querySelector("button[type='submit'], input[type='submit']");
            if (btn && !btn.disabled) {
                btn.dataset.originalText = btn.textContent || btn.value;
                if (btn.tagName === "BUTTON") {
                    btn.textContent = "Processing...";
                }
            }
        });
    });

    document.querySelectorAll("[data-copy-target]").forEach((btn) => {
        btn.addEventListener("click", async () => {
            const target = document.getElementById(btn.getAttribute("data-copy-target"));
            if (!target) return;
            try {
                await navigator.clipboard.writeText(target.value);
                const orig = btn.textContent;
                btn.textContent = "Copied";
                setTimeout(() => { btn.textContent = orig; }, 1500);
            } catch (_err) {
                target.select();
            }
        });
    });
});
