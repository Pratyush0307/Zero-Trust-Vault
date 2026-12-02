document.addEventListener("DOMContentLoaded", () => {
    const dropzone = document.getElementById("uploadDropzone");
    const fileInput = document.getElementById("fileInput");
    const fileInfo = document.getElementById("selectedFileInfo");
    const form = document.getElementById("uploadForm");
    const statusAlert = document.getElementById("uploadStatusAlert");
    if (!dropzone || !fileInput) return;

    const showFile = (file) => {
        if (!file || !fileInfo) return;
        const sizeMb = (file.size / (1024 * 1024)).toFixed(2);
        fileInfo.textContent = `Selected: ${file.name} (${sizeMb} MB)`;
    };

    const showStatus = (isSuccess, message, detailsUrl = null) => {
        if (!statusAlert) return;
        statusAlert.className = `alert ${isSuccess ? "alert-success" : "alert-danger"} mb-3`;
        statusAlert.textContent = "";
        const msgSpan = document.createElement("span");
        msgSpan.textContent = message;
        statusAlert.appendChild(msgSpan);

        if (isSuccess && detailsUrl) {
            const sep = document.createTextNode(" ");
            const link = document.createElement("a");
            link.href = detailsUrl;
            link.className = "alert-link ms-1";
            link.textContent = "View File Details";
            statusAlert.appendChild(sep);
            statusAlert.appendChild(link);
        }
    };

    dropzone.addEventListener("click", (e) => {
        if (e.target !== fileInput) {
            fileInput.click();
        }
    });
    dropzone.addEventListener("dragover", (e) => {
        e.preventDefault();
        dropzone.classList.add("dragover");
    });
    dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
    dropzone.addEventListener("drop", (e) => {
        e.preventDefault();
        dropzone.classList.remove("dragover");
        if (e.dataTransfer && e.dataTransfer.files.length > 0) {
            fileInput.files = e.dataTransfer.files;
            showFile(e.dataTransfer.files[0]);
        }
    });
    fileInput.addEventListener("change", () => {
        if (fileInput.files.length > 0) {
            showFile(fileInput.files[0]);
        }
    });

    if (form) {
        form.addEventListener("submit", async (e) => {
            e.preventDefault();
            const submitBtn = form.querySelector("button[type='submit']");
            const origText = submitBtn ? submitBtn.textContent : "";
            if (submitBtn) {
                submitBtn.disabled = true;
                submitBtn.textContent = "Encrypting & Uploading...";
            }

            try {
                const formData = new FormData(form);
                const resp = await fetch(form.action, {
                    method: "POST",
                    body: formData,
                    headers: {
                        "X-Requested-With": "XMLHttpRequest",
                        "Accept": "application/json",
                    },
                });

                const contentType = resp.headers.get("content-type") || "";
                if (contentType.includes("application/json")) {
                    const data = await resp.json();
                    if (resp.ok && data.success) {
                        showStatus(true, data.message, data.redirect_url);
                        form.reset();
                        if (fileInfo) fileInfo.textContent = "No file selected";
                    } else {
                        showStatus(false, data.message || "File upload could not be completed.");
                    }
                } else if (resp.status === 413) {
                    showStatus(false, "File exceeds the maximum allowed upload size.");
                } else if (resp.status === 429) {
                    showStatus(false, "Too many upload attempts. Please wait and try again.");
                } else if (resp.status === 400) {
                    showStatus(false, "Security validation failed (missing or expired CSRF token). Refresh and try again.");
                } else {
                    showStatus(false, `Upload failed with HTTP ${resp.status}. Please try again.`);
                }
            } catch (_err) {
                showStatus(false, "Network error occurred while uploading the file.");
            } finally {
                if (submitBtn) {
                    submitBtn.disabled = false;
                    submitBtn.textContent = origText;
                }
            }
        });
    }
});
