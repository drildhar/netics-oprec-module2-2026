# NETICS MODULE 2

Nama: Adriel Mahira Dharma<br>
NRP : 5025241097

---

## Prerequisites:
- Windows OS
- Wget
- Wazuh-agent running

## Langkah-langkah di Wazuh-agent:
1. Install [Sysmon by Sysinternals](https://learn.microsoft.com/id-id/sysinternals/downloads/sysmon)
2. Extract zip yang sudah diunduh ke suatu folder
3. Gunakan elevated terminal/powershell dan cd ke directory folder barusan
4. Jalankan kode ini untuk mendapatkan file config sysmon:
`wget -Uri https://wazuh.com/resources/blog/emulation-of-attack-techniques-and-detection-with-wazuh/sysmonconfig.xml -OutFile .\sysmonconfig.xml`
5. Jalankan command `.\Sysmon64.exe -accepteula -i sysmonconfig.xml` untuk menginstall program sysmon ke sistem Windows
6. Tambahkan config berikut ke dalam block `<ossec_config>` di `C:\Program Files (x86)\ossec-agent\ossec.conf`:
```
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```
7. Restart Wazuh-agent

## Langkah-langkah di Wazuh-manager:
1. Buat file `lodarat_rules.xml` di folder `/var/ossec/etc/rules/`:
```
touch /var/ossec/etc/rules/lodarat_rules.xml
```
2. Tambahkan rule berikut ke dalam file `/var/ossec/etc/rules/lodarat_rules.xml`:
```
<group name="Lodarat, malware,">
    <rule id="100601" level="7">
    <if_sid>61613</if_sid>
    <field name="win.eventdata.Image" type="pcre2">.*\\powershell\.exe</field>
    <field name="win.eventdata.targetFilename" type="pcre2">C:\\\\Users\\\\.+?\\\\AppData\\\\Local\\\\Microsoft\\\\Windows\\\\PowerShell\\\\StartupProfileData-NonInteractive</field>
    <description>Suspicious PowerShell startup profile file detected.</description>
    <mitre>
      <id>T1546.013</id>
    </mitre>
  </rule>

   <rule id="100602" level="12">
    <if_sid>61654</if_sid>
    <field name="win.eventdata.Image" type="pcre2">.*\\powershell\.exe</field>
    <field name="win.eventdata.targetFilename" type="pcre2">C:\\\\Users\\\\.+?\\\\AppData\\\\Local\\\\Temp\\\\.+?\.ps1</field>
    <description>Possible LodaRAT malware activity detected: $(win.eventdata.targetFilename) was executed and deleted in the temp directory.</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>

   <!-- DLL process injection -->
  <rule id="100603" level="7">
    <if_sid>61609</if_sid>
    <field name="win.eventdata.Image" type="pcre2">.*\\powershell\.exe</field>
    <field name="win.eventdata.ImageLoaded" type="pcre2">(?i)[c-z]:\\\\Windows\\\\assembly\\\\NativeImages_v4\.0\.30319_64\\\\mscorlib\\\\.*\\\\mscorlib\.ni\.dll</field>
    <description>Possible malware infection: PowerShell process loaded mscorlib.ni.dll, possibly indicating process injection.</description>
    <mitre>
        <id>T1055</id>
    </mitre>
  </rule>

  <rule id="100604" level="7">
    <if_sid>61609</if_sid>
    <field name="win.eventdata.Image" type="pcre2">.*\\powershell\.exe</field>
    <field name="win.eventdata.ImageLoaded" type="pcre2">(?i)[c-z]:\\\\Windows\\\\Microsoft\.NET\\\\Framework64\\\\v4\.0\.30319\\\\clrjit\.dll</field>
    <description>Possible malware infection: PowerShell process loaded clrjit.dll, indicating potential process injection.</description>
    <mitre>
        <id>T1055.001</id>
    </mitre>
  </rule>

  <rule id="100605" level="7">
    <if_sid>61609</if_sid>
    <field name="win.eventdata.Image" type="pcre2">.*\\powershell\.exe</field>
    <field name="win.eventdata.ImageLoaded" type="pcre2">(?i)[c-z]:\\\\Windows\\\\Microsoft\.NET\\\\Framework64\\\\v4\.0\.30319\\\\mscoreei\.dll</field>
    <description>Possible malware infection: PowerShell process loaded mscoreei.dll, indicating potential process injection.</description>
    <mitre>
        <id>T1055.001</id>
    </mitre>
  </rule>
</group>
```
