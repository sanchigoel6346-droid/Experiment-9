let token = "";

// Display messages
function showMessage(id, message, success) {
    const element = document.getElementById(id);
    element.textContent = message;
    element.className = success ? "success" : "error";
}

// API request
async function request(url, method, data) {
    const response = await fetch(url, {
        method: method,
        headers: {
            "Content-Type": "application/json",
            "Authorization": `Bearer ${token}`
        },
        body: data ? JSON.stringify(data) : undefined
    });

    const result = await response.json();

    if (!response.ok) {
        throw new Error(result.message);
    }

    return result;
}

// Registration
document.getElementById("registerForm")
    .addEventListener("submit", async (e) => {
        e.preventDefault();

        const email = document.getElementById("registerEmail").value;
        const password = document.getElementById("registerPassword").value;

        try {
            const result = await request("/register", "POST", {
                email, password
            });

            showMessage("registerMessage", result.message, true);
            e.target.reset();

        } catch (error) {
            showMessage("registerMessage", error.message, false);
        }
    });

// Login
document.getElementById("loginForm")
    .addEventListener("submit", async (e) => {
        e.preventDefault();

        const email = document.getElementById("loginEmail").value;
        const password = document.getElementById("loginPassword").value;

        try {
            const result = await request("/login", "POST", {
                email, password
            });

            token = result.token;

            const profile = await request("/profile", "GET");

            document.getElementById("profileEmail").textContent =
                profile.email;

            document.getElementById("authContainer")
                .classList.add("hidden");

            document.getElementById("profileCard")
                .classList.remove("hidden");

            e.target.reset();

        } catch (error) {
            token = "";
            showMessage("loginMessage", error.message, false);
        }
    });

// Logout
document.getElementById("logoutButton")
    .addEventListener("click", async () => {
        try {
            await request("/logout", "POST");

            token = "";

            document.getElementById("profileCard")
                .classList.add("hidden");

            document.getElementById("authContainer")
                .classList.remove("hidden");

            showMessage("loginMessage", "Logout successful!", true);

        } catch (error) {
            alert(error.message);
        }
    });