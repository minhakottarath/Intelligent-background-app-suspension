
## 📝 Project Overview
 Intelligent Background App Suspension is an advanced, system-level Python application designed to automatically optimize background processes. Unused background applications unnecessarily consume CPU cycles and RAM. Instead of killing these applications (which causes data loss),it safely "hibernates" them using OS primitives. 

On Linux systems, it implements deep memory optimization techniques (like `Cgroup v2` and `MADV_PAGEOUT`) to force inactive applications to dump their used RAM to the system swap space, thereby freeing up physical memory for the user. It features a modern interface, a real-time memory dashboard, and utilizes machine learning to intelligently predict when an application is truly idle.

## ✨ Core Features
*   **Safe Hibernation:** Uses OS primitives (`psutil`, `SIGSTOP`) to safely freeze background processes instead of killing them.
*   **Deep Memory Reclamation (Linux):** Forces applications to release physical RAM to swap using Kernel-level commands.
*   **Smart ML Predictions:** Utilizes `scikit-learn` to learn user habits and adaptively suspend applications based on historical metrics.
*   **Real-time Dashboard:** A modern UI built with `customtkinter` featuring a live-updating `matplotlib` graph visually tracking reclaimed RAM.

---

## 📂 Project Structure & File Guide

### 1. `gui_suspender.py`
This is the "Brain" and the "Face" of the project. It is the primary application file.
*   **Elevation:** Requires execution as an Administrator (Windows) or Root (Linux) to manage system processes interactively.
*   **UI:** Uses `customtkinter` to render the dashboard, process tables, and embedded `matplotlib` graphics.
*   **Engine:** Spawns a background thread that constantly loops through active processes. It checks idle times and issues suspension/resume commands automatically.
*   **Machine Learning:** Contains logic to load datasets, train a Logistic Regression prediction model, and enforce smart suspension based on predictions.

### 2. `dummy_workload.py`
This is an isolated Testing Utility designed to safely verify the application.
*   It intentionally locks into a heavy mathematical loop (`math.sqrt`) to artificially consume CPU power and prints a continuous counter to the console.
*   **Usage:** Run this script to generate a workload, then run Guardian Suspender. When suspended, the console output and CPU usage will completely stop, proving that the suspension mechanics work perfectly without risking real user applications during testing.

### 3. `seed_data.py`
A helpful utility script for the Machine Learning system.
*   Instead of waiting days for the app to collect enough real data to train the AI, running this script instantly generates hundreds of rows of realistic dummy data (simulated office hour patterns) and writes it to the CSV.
*   **Usage:** Run `python seed_data.py` to instantly populate the database so you can test the "Smart ML" training feature immediately after installation.

### 4. `process_metrics.csv`
This is the Database for the Machine Learning component.
*   A raw data file generated automatically when the "Data Log" switch is enabled in the UI.
*   It records historical metrics of processes including: Timestamp, Time of Day, Process ID, Process Name, CPU %, Memory %, and Active/Idle Status.
*   **Usage:** When you click the "**🎓 Train**" button, Pandas feeds this file to `scikit-learn` to train the prediction model on your unique system patterns.

### 5. `requirements.txt`
The Package Environment instruction file.
*   Tells `pip` exactly which third-party libraries (and their versions) are required to run the project.
*   Includes packages like: `psutil`, `customtkinter`, `pandas`, `scikit-learn`, `joblib`, and `matplotlib`.

---

## 🚀 Setup & Installation

### Prerequisites
*   Python 3.8+ installed on your system.
*   Administrative/Root privileges.

### Installation
1. Clone or download this repository.
2. Open your terminal/command prompt in the project folder.
3. Install the required dependencies:
   ```bash
   pip install -r requirements.txt
   ```

## 💻 Usage Instructions

1. **Start the Application:**
   Run the main GUI file (Ensure you run your terminal as an Administrator on Windows, or use `sudo` on Linux):
   ```bash
   python gui_suspender.py
   ```

2. **Data Logging (Recommended):**
   Toggle the "Data Log" switch on to begin generating `process_metrics.csv` over time.

3. **Enable Smart ML:**
   Once you have sufficient logged data, click the "**🎓 Train**" button. After training is complete, toggle "**🧠 Smart ML**" on to let the AI manage suspension timings.

4. **Testing:**
   In a separate terminal window, type `python dummy_workload.py`. Observe Guardian Suspender intelligently put this process to sleep.
