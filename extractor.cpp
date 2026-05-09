#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <map>
#include <algorithm>
#include <iomanip>
#include <chrono>

namespace C {
    const std::string RESET   = "\033[0m";
    const std::string BOLD    = "\033[1m";
    const std::string WHM_DOM = "\033[38;5;51m";
    const std::string CP_DOM  = "\033[38;5;82m";
    const std::string WP_DOM  = "\033[38;5;213m";
    const std::string JM_DOM  = "\033[38;5;214m";
    const std::string WHM_H   = "\033[1;38;5;51m";
    const std::string CP_H    = "\033[1;38;5;82m";
    const std::string WP_H    = "\033[1;38;5;213m";
    const std::string JM_H    = "\033[1;38;5;214m";
    const std::string PORT    = "\033[38;5;245m";
    const std::string SEP     = "\033[38;5;238m";
    const std::string USER    = "\033[38;5;228m";
    const std::string PASS    = "\033[38;5;203m";
    const std::string WHITE   = "\033[97m";
    const std::string GRAY    = "\033[38;5;245m";
    const std::string DKGRAY  = "\033[38;5;238m";
    const std::string GREEN   = "\033[32m";
    const std::string YELLOW  = "\033[33m";
    const std::string CYAN    = "\033[36m";
}

struct TypeTheme { std::string domCol, hdrCol, label; };
const std::map<std::string, TypeTheme> THEMES = {
    {"WHM",       {C::WHM_DOM, C::WHM_H, "WHM"}},
    {"CPANEL",    {C::CP_DOM,  C::CP_H,  "CPANEL"}},
    {"WORDPRESS", {C::WP_DOM,  C::WP_H,  "WORDPRESS"}},
    {"JOOMLA",    {C::JM_DOM,  C::JM_H,  "JOOMLA"}},
};

struct Entry {
    std::string hostname, port, path, username, password, type;
};

std::string toLower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), ::tolower);
    return s;
}

std::string trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return "";
    return s.substr(a, s.find_last_not_of(" \t\r\n") - a + 1);
}

bool isValidPort(const std::string& s, std::string& out) {
    if (s.empty() || s.size() > 5) return false;
    for (char c : s) if (!isdigit(c)) return false;
    int n = std::stoi(s);
    if (n < 1 || n > 65535) return false;
    out = s;
    return true;
}

// ─── DETECTION RULES ────────────────────────────────────────────────────────
//
//  WHM       → port HARUS 2086 atau 2087. Titik.
//  cPanel    → port HARUS 2082 atau 2083. Titik.
//  WordPress → path HARUS mengandung /wp-login atau /wp-admin
//              domain BUKAN wordpress.com / hosted platform
//  Joomla    → path HARUS mengandung /administrator
//              domain BUKAN localhost / hostinger / hpanel
//
std::string detectType(const std::string& hostname,
                       const std::string& port,
                       const std::string& path) {
    std::string h = toLower(hostname);
    std::string p = toLower(path);

    // WHM — port only, strict
    if (port == "2087" || port == "2086") return "WHM";

    // cPanel — port only, strict
    if (port == "2083" || port == "2082") return "CPANEL";

    // WordPress — path must have login/admin page
    // Exclude hosted platforms
    static const std::vector<std::string> HOSTED = {
        "wordpress.com","tumblr.com","wix.com","weebly.com","squarespace.com",
        "blogger.com","blogspot.com","medium.com"
    };
    bool hosted = false;
    for (const auto& d : HOSTED)
        if (h == d || (h.size() > d.size() && h.substr(h.size()-d.size()-1) == "."+d))
            { hosted = true; break; }

    if (!hosted &&
        (p.find("/wp-login.php") != std::string::npos ||
         p.find("/wp-admin/")    != std::string::npos ||
         p.find("/wp-admin")     != std::string::npos))
        return "WORDPRESS";

    // Joomla — path must have /administrator
    // Exclude localhost and hosting dashboards
    if (h == "localhost" || h == "127.0.0.1") return "";
    if (h.find("hostinger") != std::string::npos) return "";
    if (h.find("hpanel")    != std::string::npos) return "";

    if (p.find("/administrator") != std::string::npos)
        return "JOOMLA";

    return "";
}

// ─── URL PARSER ─────────────────────────────────────────────────────────────
// Handles:
//   https://host:port/path:user:pass
//   http://host/path:user:pass
//   host:port:user:pass
//   host:port|user|pass
void splitCredentials(const std::string& s, std::string& user, std::string& pass) {
    size_t p = s.find(':');
    if (p == std::string::npos) { user = s; }
    else { user = s.substr(0,p); pass = s.substr(p+1); }
}

bool parseLine(const std::string& rawLine, Entry& entry) {
    std::string line = trim(rawLine);
    if (line.empty() || line[0] == '#') return false;

    std::string work    = line;
    std::string defPort = "80";

    // Strip protocol, remember default port
    if (work.compare(0,8,"https://") == 0) { work = work.substr(8); defPort = "443"; }
    else if (work.compare(0,7,"http://")  == 0) { work = work.substr(7); }
    else {
        size_t sc = work.find("://");
        if (sc != std::string::npos && sc < 12) return false; // skip android://, ftp://
    }

    std::string hostname, port, path, username, password;

    // ── PIPE FORMAT: host:port[/path]|user|pass ──────────────────────────
    size_t pipePos = work.find('|');
    if (pipePos != std::string::npos) {
        std::string urlPart  = work.substr(0, pipePos);
        std::string credPart = work.substr(pipePos + 1);

        size_t i = 0;
        while (i < urlPart.size() && urlPart[i] != ':' && urlPart[i] != '/') hostname += urlPart[i++];

        port = defPort;
        if (i < urlPart.size() && urlPart[i] == ':') {
            i++;
            std::string tok;
            while (i < urlPart.size() && urlPart[i] != '/' && urlPart[i] != ':') tok += urlPart[i++];
            std::string v; if (isValidPort(tok,v)) port = v;
        }
        if (i < urlPart.size() && urlPart[i] == '/') path = urlPart.substr(i);

        size_t p2 = credPart.find('|');
        if (p2 != std::string::npos) { username = credPart.substr(0,p2); password = credPart.substr(p2+1); }
        else username = credPart;

    // ── COLON FORMAT: host:port[/path]:user[:pass] ───────────────────────
    } else {
        size_t i = 0;
        while (i < work.size() && work[i] != ':' && work[i] != '/') hostname += work[i++];

        port = defPort;
        if (i < work.size() && work[i] == ':') {
            i++;
            std::string tok;
            while (i < work.size() && work[i] != '/' && work[i] != ':') tok += work[i++];

            std::string v;
            if (isValidPort(tok, v)) {
                port = v;
                if (i < work.size() && work[i] == '/') // skip path
                    while (i < work.size() && work[i] != ':') path += work[i++];
                if (i >= work.size() || work[i] != ':') return false;
                i++;
                splitCredentials(work.substr(i), username, password);
            } else {
                // tok is username (no port in URL)
                port = defPort;
                username = tok;
                if (i < work.size() && work[i] == ':') password = work.substr(i+1);
            }
        } else if (i < work.size() && work[i] == '/') {
            // host/path:user:pass
            while (i < work.size() && work[i] != ':') path += work[i++];
            if (i >= work.size() || work[i] != ':') return false;
            i++;
            splitCredentials(work.substr(i), username, password);
        } else {
            return false;
        }
    }

    // ── Filters ──────────────────────────────────────────────────────────
    if (hostname.empty())                        return false;
    if (hostname == "localhost")                 return false;
    if (hostname == "127.0.0.1")                return false;
    if (username.empty())                        return false;
    if (username == "?" || username == "None")   return false;
    if (username.find('{') != std::string::npos) return false; // template junk

    std::string type = detectType(hostname, port, path);
    if (type.empty()) return false;

    entry = {hostname, port, path, username, password, type};
    return true;
}

// ─── OUTPUT ──────────────────────────────────────────────────────────────────

// Format output per tipe:
//   WHM/cPanel : host:port|user|pass       (port sudah cukup identifier)
//   WP/Joomla  : host/path:port|user|pass  (perlu path biar tau URL loginnya)
std::string formatEntry(const Entry& e) {
    bool needPort = (e.type == "WHM" || e.type == "CPANEL");
    std::string domain = e.hostname;
    if ((e.type == "WORDPRESS" || e.type == "JOOMLA") && !e.path.empty())
        domain += e.path;
    if (needPort)
        return domain + ":" + e.port + "|" + e.username + "|" + e.password;
    else
        return domain + "|" + e.username + "|" + e.password;
}

void printEntry(const Entry& e) {
    const auto& th = THEMES.at(e.type);
    bool needPort = (e.type == "WHM" || e.type == "CPANEL");

    std::string domain = e.hostname;
    if ((e.type == "WORDPRESS" || e.type == "JOOMLA") && !e.path.empty())
        domain += e.path;

    std::cout << "  " << C::DKGRAY << "| " << C::RESET
              << th.domCol << C::BOLD << domain << C::RESET;
    if (needPort)
        std::cout << C::SEP << ":" << C::PORT << e.port;
    std::cout << C::SEP    << " | "
              << C::USER   << e.username
              << C::SEP    << " | "
              << C::PASS   << e.password
              << C::RESET  << "\n";
}

void printBanner() {
    std::cout
        << C::BOLD << C::DKGRAY
        << "\n  ╔══════════════════════════════════════════╗\n"
        << "  ║" << C::CYAN  << "        DOMAIN EXTRACTOR v4.0             " << C::DKGRAY << "║\n"
        << "  ║" << C::GRAY  << "   WHM | cPanel | WordPress | Joomla      " << C::DKGRAY << "║\n"
        << "  ╚══════════════════════════════════════════╝\n"
        << C::RESET << "\n";
}

void printProgress(long long lines, long long matched, double sec) {
    std::cerr << "\r  " << C::DKGRAY << "Scanning: "
              << C::WHITE  << std::setw(10) << lines   << C::GRAY << " lines | "
              << C::GREEN  << std::setw(7)  << matched << C::GRAY << " found | "
              << C::YELLOW << std::fixed << std::setprecision(1) << sec << "s"
              << C::RESET  << "   " << std::flush;
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printBanner();
        std::cout
            << C::YELLOW << "  Usage: " << C::RESET << argv[0]
            << C::GRAY   << " <input.txt> [prefix_output]\n\n"
            << "  Aturan deteksi (STRICT):\n"
            << C::WHM_DOM << "    WHM       " << C::GRAY << "port 2086 atau 2087 WAJIB\n"
            << C::CP_DOM  << "    cPanel    " << C::GRAY << "port 2082 atau 2083 WAJIB\n"
            << C::WP_DOM  << "    WordPress " << C::GRAY << "path /wp-login.php atau /wp-admin/\n"
            << C::JM_DOM  << "    Joomla    " << C::GRAY << "path /administrator\n"
            << C::RESET   << "\n";
        return 1;
    }

    std::string inputFile = argv[1];
    std::string prefix    = (argc > 2) ? argv[2] : "result";
    if (prefix.size() > 4 && prefix.compare(prefix.size()-4,4,".txt") == 0)
        prefix.erase(prefix.size()-4);

    std::ifstream inFile(inputFile);
    if (!inFile.is_open()) {
        std::cerr << "\n  [!] Tidak bisa buka: " << inputFile << "\n";
        return 1;
    }

    printBanner();
    std::cout << C::GRAY << "  File   : " << C::WHITE << inputFile << C::RESET << "\n\n";

    const std::vector<std::string> ORDER = {"WHM","CPANEL","WORDPRESS","JOOMLA"};
    std::map<std::string, std::ofstream> outFiles;
    std::map<std::string, std::string>   outNames;
    for (const auto& t : ORDER) {
        std::string name = prefix + "_" + toLower(t) + ".txt";
        outNames[t] = name;
        outFiles[t].open(name);
    }
    std::ofstream allFile(prefix + "_all.txt");

    auto tStart = std::chrono::steady_clock::now();
    std::string line;
    long long totalLines = 0, matched = 0;
    std::map<std::string,long long> counts={{"WHM",0},{"CPANEL",0},{"WORDPRESS",0},{"JOOMLA",0}};

    while (std::getline(inFile, line)) {
        ++totalLines;
        if (totalLines % 500000 == 0) {
            double sec = std::chrono::duration<double>(std::chrono::steady_clock::now()-tStart).count();
            printProgress(totalLines, matched, sec);
        }

        Entry e;
        if (!parseLine(line, e)) continue;

        ++matched;
        ++counts[e.type];

        printEntry(e);

        std::string out = formatEntry(e) + "\n";
        if (outFiles[e.type].is_open()) outFiles[e.type] << out;
        if (allFile.is_open())          allFile << "[" << e.type << "] " << out;
    }
    inFile.close();
    std::cerr << "\r" << std::string(65,' ') << "\r";

    double elapsed = std::chrono::duration<double>(std::chrono::steady_clock::now()-tStart).count();

    std::cout << "\n" << C::DKGRAY << "  " << std::string(46,'=') << C::RESET << "\n";
    std::cout << C::GRAY  << "  Total  : " << C::WHITE  << totalLines << "\n";
    std::cout << C::GRAY  << "  Matched: " << C::GREEN  << matched    << C::RESET << "\n";
    std::cout << C::GRAY  << "  Time   : " << C::YELLOW << std::fixed << std::setprecision(2) << elapsed << "s\n\n" << C::RESET;

    for (const auto& t : ORDER) {
        if (counts[t] == 0) continue;
        const auto& th = THEMES.at(t);
        outFiles[t].close();
        std::cout << "  " << th.hdrCol << std::setw(10) << std::left << th.label << C::RESET
                  << C::GRAY  << std::setw(8) << std::right << counts[t] << " entries"
                  << C::DKGRAY << " -> " << C::WHITE << outNames[t] << C::RESET << "\n";
    }
    if (allFile.is_open()) {
        allFile.close();
        std::cout << "  " << C::CYAN << std::setw(10) << std::left << "ALL" << C::RESET
                  << C::GRAY  << std::setw(8) << std::right << matched << " entries"
                  << C::DKGRAY << " -> " << C::WHITE << prefix + "_all.txt" << C::RESET << "\n";
    }
    std::cout << C::DKGRAY << "  " << std::string(46,'=') << C::RESET << "\n\n";
    return 0;
}
