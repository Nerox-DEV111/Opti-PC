package main

// Module « C » : inventaire complet des composants du PC.
// Une seule requête PowerShell renvoie des lignes « SECTION|clé|valeur »
// (valeurs brutes, clés ASCII) ; la mise en forme en français se fait en Go.
// Volontairement absents : numéros de série, adresses MAC, nom du PC
// (la liste peut ainsi être partagée sur un forum sans risque).

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

var hwScriptLines = []string{
	`$ProgressPreference='SilentlyContinue'`,
	`function o($s,$k,$v) { if ($null -ne $v) { $t=([string]$v).Trim(); if ($t -ne '') { $s+'|'+$k+'|'+$t } } }`,
	`function d($x) { if ($x) { $x.ToString('yyyy-MM-dd') } }`,
	// Système
	`try { $os=Get-CimInstance Win32_OperatingSystem; o 'SYS' 'arch' $os.OSArchitecture; o 'SYS' 'install' (d $os.InstallDate) } catch {}`,
	`try { $cs=Get-CimInstance Win32_ComputerSystem; o 'SYS' 'mfr' $cs.Manufacturer; o 'SYS' 'model' $cs.Model } catch {}`,
	// Processeur
	`try { foreach ($c in Get-CimInstance Win32_Processor) { o 'CPU' '#' $c.Name; o 'CPU' 'cores' $c.NumberOfCores; o 'CPU' 'threads' $c.NumberOfLogicalProcessors; o 'CPU' 'mhz' $c.MaxClockSpeed; o 'CPU' 'l2' $c.L2CacheSize; o 'CPU' 'l3' $c.L3CacheSize; o 'CPU' 'socket' $c.SocketDesignation } } catch {}`,
	// Carte graphique (vraie quantité de mémoire vidéo lue dans le registre : AdapterRAM plafonne à 4 Go)
	`$vm=@{}`,
	`try { Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}\0*' -ErrorAction SilentlyContinue | ForEach-Object { $q=$_.'HardwareInformation.qwMemorySize'; if ($q -is [byte[]]) { $q=[BitConverter]::ToUInt64($q,0) }; if ($q -and $_.DriverDesc) { $vm[$_.DriverDesc]=$q } } } catch {}`,
	`try { foreach ($g in Get-CimInstance Win32_VideoController) { o 'GPU' '#' $g.Name; $m=$vm[$g.Name]; if (-not $m) { $m=$g.AdapterRAM }; o 'GPU' 'vram' $m; o 'GPU' 'drv' $g.DriverVersion; o 'GPU' 'drvdate' (d $g.DriverDate); if ($g.CurrentHorizontalResolution) { o 'GPU' 'res' ([string]$g.CurrentHorizontalResolution+' x '+$g.CurrentVerticalResolution); o 'GPU' 'hz' $g.CurrentRefreshRate } } } catch {}`,
	// Mémoire vive
	`try { $a=@(Get-CimInstance Win32_PhysicalMemoryArray | Where-Object { $_.Use -eq 3 }); o 'RAM' 'slots' (($a | Measure-Object MemoryDevices -Sum).Sum); o 'RAM' 'max' (($a | Measure-Object MaxCapacityEx -Sum).Sum) } catch {}`,
	`try { foreach ($m in Get-CimInstance Win32_PhysicalMemory) { o 'RAM' '#' $m.DeviceLocator; o 'RAM' 'cap' $m.Capacity; o 'RAM' 'type' $m.SMBIOSMemoryType; o 'RAM' 'conf' $m.ConfiguredClockSpeed; o 'RAM' 'speed' $m.Speed; o 'RAM' 'mfr' $m.Manufacturer; o 'RAM' 'part' $m.PartNumber; o 'RAM' 'ff' $m.FormFactor } } catch {}`,
	// Carte mère, BIOS, sécurité
	`try { $b=Get-CimInstance Win32_BaseBoard; o 'MB' 'mfr' $b.Manufacturer; o 'MB' 'product' $b.Product; o 'MB' 'ver' $b.Version } catch {}`,
	`try { $bi=Get-CimInstance Win32_BIOS; o 'BIOS' 'mfr' $bi.Manufacturer; o 'BIOS' 'ver' $bi.SMBIOSBIOSVersion; o 'BIOS' 'date' (d $bi.ReleaseDate) } catch {}`,
	`try { o 'BIOS' 'secureboot' ([string](Confirm-SecureBootUEFI -ErrorAction Stop)) } catch { o 'BIOS' 'secureboot' 'unsupported' }`,
	`try { $t=Get-CimInstance -Namespace root/cimv2/Security/MicrosoftTpm -ClassName Win32_Tpm -ErrorAction Stop; if ($t) { o 'BIOS' 'tpm' (($t.SpecVersion -split ',')[0]) } else { o 'BIOS' 'tpm' 'none' } } catch { o 'BIOS' 'tpm' 'none' }`,
	// Stockage
	`try { foreach ($k in Get-PhysicalDisk) { o 'DISK' '#' $k.FriendlyName; o 'DISK' 'size' $k.Size; o 'DISK' 'media' $k.MediaType; o 'DISK' 'bus' $k.BusType; o 'DISK' 'health' $k.HealthStatus } } catch {}`,
	`try { foreach ($v in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') { o 'VOL' '#' $v.DeviceID; o 'VOL' 'label' $v.VolumeName; o 'VOL' 'size' $v.Size; o 'VOL' 'free' $v.FreeSpace; o 'VOL' 'fs' $v.FileSystem } } catch {}`,
	// Écrans
	`$bp=@{}`,
	`try { Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorBasicDisplayParams -ErrorAction Stop | ForEach-Object { $bp[$_.InstanceName]=$_ } } catch {}`,
	`try { foreach ($m in Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID -ErrorAction Stop) { $n=($m.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ''; if (-not $n) { $n='generic' }; o 'MON' '#' $n; o 'MON' 'mfr' (($m.ManufacturerName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ }) -join ''); o 'MON' 'year' $m.YearOfManufacture; $p=$bp[$m.InstanceName]; if ($p -and $p.MaxHorizontalImageSize) { o 'MON' 'diag' ([math]::Sqrt([math]::Pow($p.MaxHorizontalImageSize,2)+[math]::Pow($p.MaxVerticalImageSize,2))/2.54) } } } catch {}`,
	// Réseau, audio
	`try { foreach ($n in Get-NetAdapter -Physical) { o 'NET' '#' $n.InterfaceDescription; o 'NET' 'status' $n.Status; o 'NET' 'speed' $n.LinkSpeed } } catch {}`,
	`try { foreach ($s in Get-CimInstance Win32_SoundDevice) { o 'AUDIO' '#' $s.Name } } catch {}`,
	// Batterie (PC portable)
	`try { $w=Get-CimInstance Win32_Battery | Select-Object -First 1; if ($w) { o 'BAT' '#' $w.Name; o 'BAT' 'charge' $w.EstimatedChargeRemaining } } catch {}`,
	`try { $bs=Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData -ErrorAction Stop | Select-Object -First 1; $bf=Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity -ErrorAction Stop | Select-Object -First 1; o 'BAT' 'design' $bs.DesignedCapacity; o 'BAT' 'full' $bf.FullChargedCapacity } catch {}`,
}

type hwItem struct {
	title string
	kv    [][2]string // clé brute, valeur brute
}

var hwSections = []struct{ code, title string }{
	{"SYS", "Système"},
	{"CPU", "Processeur"},
	{"GPU", "Carte graphique"},
	{"RAM", "Mémoire vive (RAM)"},
	{"MB", "Carte mère"},
	{"BIOS", "BIOS et sécurité"},
	{"DISK", "Disques"},
	{"VOL", "Partitions"},
	{"MON", "Écrans"},
	{"NET", "Cartes réseau"},
	{"AUDIO", "Audio"},
	{"BAT", "Batterie"},
}

var hwLabels = map[string]string{
	"arch": "Architecture", "install": "Windows installé le", "mfr": "Fabricant", "model": "Modèle",
	"cores": "Cœurs", "threads": "Threads", "mhz": "Fréquence de base", "l2": "Cache L2", "l3": "Cache L3", "socket": "Socket",
	"vram": "Mémoire vidéo", "drv": "Version du pilote", "drvdate": "Date du pilote", "res": "Résolution actuelle", "hz": "Fréquence d'affichage",
	"slots": "Emplacements sur la carte mère", "max": "Capacité max. supportée", "cap": "Capacité", "type": "Type",
	"conf": "Vitesse actuelle", "speed": "Vitesse nominale", "part": "Référence", "ff": "Format",
	"product": "Modèle", "ver": "Version", "date": "Date", "secureboot": "Secure Boot", "tpm": "Puce TPM",
	"size": "Capacité", "media": "Type", "bus": "Interface", "health": "État de santé",
	"label": "Nom", "free": "Espace libre", "fs": "Système de fichiers",
	"year": "Année de fabrication", "diag": "Taille",
	"status": "État", "charge": "Charge", "design": "Capacité d'origine", "full": "Capacité actuelle",
}

// hwFormat convertit une valeur brute en texte lisible (et indique si elle est alarmante).
func hwFormat(code, key, v string) (string, bool) {
	n, _ := strconv.ParseFloat(v, 64)
	bytes := func(f float64) string { return humanSize(int64(f)) }
	date := func() string {
		if t, err := time.Parse("2006-01-02", v); err == nil {
			return t.Format("02/01/2006")
		}
		return v
	}
	switch key {
	case "vram", "cap", "size", "free":
		return bytes(n), false
	case "max":
		return bytes(n * 1024), false // Ko
	case "mhz":
		return fmt.Sprintf("%.2f GHz", n/1000), false
	case "l2", "l3":
		if n >= 1024 {
			return fmt.Sprintf("%g Mo", n/1024), false
		}
		return fmt.Sprintf("%g Ko", n), false
	case "hz":
		return v + " Hz", false
	case "conf", "speed":
		return v + " MT/s", false
	case "install", "drvdate", "date":
		return date(), false
	case "diag":
		return fmt.Sprintf("%.0f pouces (environ)", n), false
	case "charge":
		return v + " %", false
	case "design", "full":
		return fmt.Sprintf("%.0f mWh", n), false
	case "type":
		types := map[string]string{"20": "DDR", "21": "DDR2", "24": "DDR3", "26": "DDR4", "27": "LPDDR", "28": "LPDDR2",
			"29": "LPDDR3", "30": "LPDDR4", "34": "DDR5", "35": "LPDDR5"}
		if t, ok := types[v]; ok {
			return t, false
		}
		return "", false
	case "ff":
		switch v {
		case "8":
			return "DIMM (PC fixe)", false
		case "12":
			return "SO-DIMM (PC portable)", false
		}
		return v, false
	case "media":
		switch strings.ToUpper(v) {
		case "3", "HDD":
			return "Disque dur (HDD)", false
		case "4", "SSD":
			return "SSD", false
		case "5", "SCM":
			return "SCM", false
		}
		return "Non déterminé", false
	case "bus":
		buses := map[string]string{"17": "NVMe", "11": "SATA", "7": "USB", "8": "RAID", "10": "SAS", "6": "Fibre Channel", "15": "Virtuel"}
		if b, ok := buses[v]; ok {
			return b, false
		}
		return v, false
	case "health":
		switch strings.ToLower(v) {
		case "0", "healthy":
			return "Bon", false
		case "1", "warning":
			return "ATTENTION – sauvegardez vos données", true
		case "2", "unhealthy":
			return "MAUVAIS – disque en fin de vie, sauvegardez vite !", true
		}
		return v, false
	case "secureboot":
		switch strings.ToLower(v) {
		case "true":
			return "Activé", false
		case "false":
			return "Désactivé", false
		}
		return "Non pris en charge (BIOS en mode ancien / Legacy)", false
	case "tpm":
		if v == "none" {
			return "Absente ou désactivée", false
		}
		return "TPM " + v, false
	case "status":
		switch strings.ToLower(v) {
		case "up":
			return "Connectée", false
		case "disconnected":
			return "Déconnectée", false
		case "disabled":
			return "Désactivée", false
		}
		return v, false
	case "mfr", "part":
		if strings.EqualFold(v, "Unknown") || strings.EqualFold(v, "To be filled by O.E.M.") || strings.EqualFold(v, "Default string") {
			return "", false
		}
	}
	return v, false
}

func hardwareInfo() {
	section("Composants du PC")
	info("Lecture des composants en cours (quelques secondes)...")
	lines, _ := psLines(strings.Join(hwScriptLines, "; "))

	data := map[string][]*hwItem{}
	for _, l := range lines {
		parts := strings.SplitN(l, "|", 3)
		if len(parts) != 3 {
			continue
		}
		code, key, val := parts[0], parts[1], parts[2]
		items := data[code]
		if key == "#" || len(items) == 0 {
			title := ""
			if key == "#" {
				title = val
			}
			items = append(items, &hwItem{title: title})
			data[code] = items
			if key == "#" {
				continue
			}
		}
		last := items[len(items)-1]
		last.kv = append(last.kv, [2]string{key, val})
	}

	// Lignes ajoutées côté Go.
	data["SYS"] = append([]*hwItem{{title: windowsVersion()}}, data["SYS"]...)
	if items := data["MON"]; items != nil {
		for _, it := range items {
			if it.title == "generic" {
				it.title = "Écran (nom non communiqué)"
			}
		}
	}

	var plain strings.Builder
	out := func(colored, text string) {
		fmt.Println(colored)
		plain.WriteString(text + "\r\n")
	}

	fmt.Println()
	for _, s := range hwSections {
		items := data[s.code]
		if len(items) == 0 {
			continue
		}
		out(col(cBold+cCyan, "=== "+s.title+" ==="), "=== "+s.title+" ===")
		if s.code == "RAM" {
			if sum := ramSummary(items); sum != "" {
				out("  "+col(cBold, sum), "  "+sum)
			}
		}
		if s.code == "BAT" {
			if h := batteryHealth(items); h != "" {
				out("  "+col(cBold, h), "  "+h)
			}
		}
		for _, it := range items {
			indent := "  "
			if it.title != "" {
				out("  "+col(cBold, "▸ "+it.title), "  > "+it.title)
				indent = "      "
			}
			for _, kv := range it.kv {
				label, ok := hwLabels[kv[0]]
				if !ok {
					continue
				}
				val, alarm := hwFormat(s.code, kv[0], kv[1])
				if val == "" {
					continue
				}
				line := fmt.Sprintf("%s%-30s %s", indent, label+" :", val)
				if alarm {
					out(col(cRed+cBold, line), line)
				} else {
					out(indent+col(cDim, fmt.Sprintf("%-30s", label+" :"))+" "+val, line)
				}
			}
		}
		out("", "")
	}

	if len(lines) == 0 {
		fail("Impossible de lire les composants (PowerShell indisponible ?)")
		return
	}
	if confirm("  Enregistrer cette liste sur le Bureau ?") {
		name := "Opti-PC_composants_" + time.Now().Format("2006-01-02_15h04") + ".txt"
		path := filepath.Join(desktopDir(), name)
		header := "Opti-PC " + version + " - Composants du PC - " + time.Now().Format("02/01/2006 15:04") + "\r\n\r\n"
		content := append([]byte{0xEF, 0xBB, 0xBF}, []byte(header+plain.String())...)
		if err := os.WriteFile(path, content, 0o644); err != nil {
			fail("Échec de l'enregistrement : %v", err)
		} else {
			ok("Liste enregistrée sur le Bureau : %s", name)
		}
	}
}

// ramSummary : « 32 Go au total – 2 barrettes sur 4 emplacements ».
func ramSummary(items []*hwItem) string {
	var total float64
	sticks, slots := 0, 0
	for _, it := range items {
		for _, kv := range it.kv {
			switch kv[0] {
			case "cap":
				f, _ := strconv.ParseFloat(kv[1], 64)
				total += f
				sticks++
			case "slots":
				slots, _ = strconv.Atoi(kv[1])
			}
		}
	}
	if sticks == 0 {
		return ""
	}
	s := fmt.Sprintf("%s au total – %d barrette(s)", humanSize(int64(total)), sticks)
	if slots >= sticks && slots > 0 {
		s += fmt.Sprintf(" sur %d emplacement(s)", slots)
		if free := slots - sticks; free > 0 {
			s += fmt.Sprintf(" (%d libre(s) pour ajouter de la RAM)", free)
		}
	}
	return s
}

// batteryHealth : « Santé de la batterie : 87 % de sa capacité d'origine ».
func batteryHealth(items []*hwItem) string {
	var design, full float64
	for _, it := range items {
		for _, kv := range it.kv {
			f, _ := strconv.ParseFloat(kv[1], 64)
			switch kv[0] {
			case "design":
				design = f
			case "full":
				full = f
			}
		}
	}
	if design <= 0 || full <= 0 {
		return ""
	}
	pct := math.Min(100, full*100/design)
	s := fmt.Sprintf("Santé de la batterie : %.0f %% de sa capacité d'origine", pct)
	if pct < 60 {
		s += " (usée, pensez à la remplacer)"
	}
	return s
}
