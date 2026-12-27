/* SPDX-License-Identifier: MIT */

package com.tianguafangge;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.app.Dialog;
import android.app.AppOpsManager;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.database.Cursor;
import android.graphics.Color;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.provider.OpenableColumns;
import android.text.method.ScrollingMovementMethod;
import android.view.Gravity;
import android.view.KeyEvent;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;
import android.widget.Toast;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import rikka.shizuku.Shizuku;
import roro.stellar.Stellar;

public class MainActivity extends Activity {

	private TextView tvStatus;
	private TextView tvRuleStatus;
	private TextView tvVersionBadge;
	private TextView tvOnlineScanStatus;
	private TextView tvStatusHint;
	private TextView tvTerminalOutput;
	private TextView tvDeviceInfo;
	private TextView navProtection;
	private TextView navPermissions;
	private TextView navTerminal;
	private TextView navDevice;
	private EditText etTerminalCommand;
	private ImageView ivStatusIcon;
	private View heroCard;
	private static final int PICK_FILE_REQUEST = 100;
	private static final int PICK_WHITELIST_FILE_REQUEST = 101;
	private static final int STORAGE_REQUEST = 200;
	private static final int GRANT_ALL_REQUEST = 201;
	private static final int MANAGE_STORAGE_REQUEST = 202;
	private static final int CLOUDFLARE_CHALLENGE_REQUEST = 300;
	/** 无障碍服务唤起主界面时携带的参数：直接打开救机控制台。 */
	public static final String EXTRA_OPEN_CONSOLE = "open_console";

	private Button btnAccessibility;
	private Button btnUpdateRules;
	private Button btnPermAllFiles;
	private Button btnPermNotifications;
	private Button btnPermOverlay;
	private Button btnPermAccessibility;
	private Button btnPermUsage;
	private Button btnPermShizuku;
	private Button btnPermRoot;
	private boolean ruleUpdateRunning;
	private boolean remoteConfigRunning;
	private boolean scanVersionRefreshing;
	private boolean privilegedPermissionSetupRunning;
	private boolean privilegedPermissionSetupApplied;
	private Handler mainHandler = new Handler(Looper.getMainLooper());
	private Runnable cloudflareRetry;
	private String pendingTerminalCommand;
	private boolean pendingRandomPackageInstall;
	private boolean randomPackageInstallRunning;

	// ==========================================
	// ⚠️ 把这里的网址换成你自己的公告直链！
	// ==========================================
	private static final String NOTICE_URL = "https://raw.githubusercontent.com/topjohnwu/Magisk/master/README.md";

	// 音量键紧急触发：1.5 秒内连续按 7 次音量下键调出救机控制台
	private static final long VOLUME_WINDOW_MS = 1500;
	private static final int VOLUME_TRIGGER_COUNT = 7;
	private static final int VOLUME_PURGE_COUNT = 10;
	private int volDownCount = 0;
	private long lastVolDownAt = 0;

	// 参与目录扫描的文本/脚本后缀
	private static final Set<String> SCAN_EXT = new HashSet<String>(Arrays.asList(
		".sh", ".bash", ".zsh", ".txt", ".bat", ".cmd", ".rc", ".prop", ".conf",
		".js", ".mjs", ".cjs", ".lua", ".py", ".ps1", ".vbs", ".php", ".pl",
		".rb", ".html", ".htm", ".au3"
	));
	private static final int MAX_CLOUD_DIR_SCANS = 20;

	// Shizuku 授权结果监听
	private final Shizuku.OnRequestPermissionResultListener shizukuListener =
		new Shizuku.OnRequestPermissionResultListener() {
			@Override
			public void onRequestPermissionResult(int requestCode, int grantResult) {
				if (requestCode != ShizukuHelper.REQUEST_CODE) return;
				boolean ok = grantResult == PackageManager.PERMISSION_GRANTED;
				Toast.makeText(MainActivity.this,
					ok ? "Shizuku 授权成功，可用免 root 冻结" : "Shizuku 授权被拒绝",
					Toast.LENGTH_LONG).show();
				if (ok) {
					applyPrivilegedPermissions(false);
					if (pendingRandomPackageInstall) installRandomPackageCopy();
				}
				refreshStatus();
			}
		};
	private final Stellar.OnRequestPermissionResultListener stellarListener =
		new Stellar.OnRequestPermissionResultListener() {
			@Override
			public void onRequestPermissionResult(
				int requestCode,
				boolean granted,
				boolean oneTime
			) {
				if (requestCode != StellarPrivilegeHelper.REQUEST_CODE) return;
				Toast.makeText(
					MainActivity.this,
					granted
						? (oneTime ? "Stellar 已一次性授权" : "Stellar 授权成功")
						: "Stellar 授权被拒绝",
					Toast.LENGTH_LONG
				).show();
				if (granted) {
					applyPrivilegedPermissions(true);
					if (pendingRandomPackageInstall) installRandomPackageCopy();
				}
				refreshStatus();
			}
		};

	@Override
	protected void onCreate(Bundle savedInstanceState) {
		super.onCreate(savedInstanceState);
		setContentView(R.layout.activity_main);

		// 启动完整性校验：服务器判定安装包被篡改时切到阻断页并退出
		verifyAppIntegrity();

		final boolean fromConsoleTrigger = getIntent() != null
			&& getIntent().getBooleanExtra(EXTRA_OPEN_CONSOLE, false);

		// 由音量键 / 通知唤起时，跳过广告和公告，直接进控制台
		if (!fromConsoleTrigger) {
			showCharityAd();
		}

		tvStatus = (TextView) findViewById(R.id.tv_status);
		tvRuleStatus = (TextView) findViewById(R.id.tv_rule_status);
		tvVersionBadge = (TextView) findViewById(R.id.tv_version_badge);
		tvOnlineScanStatus = (TextView) findViewById(R.id.tv_online_scan_status);
		tvStatusHint = (TextView) findViewById(R.id.tv_status_hint);
		ivStatusIcon = (ImageView) findViewById(R.id.iv_status_icon);
		heroCard = findViewById(R.id.hero_card);
		Button btnStart = (Button) findViewById(R.id.btn_start);
		Button btnScanFile = (Button) findViewById(R.id.btn_scan_file);
		Button btnScanApps = (Button) findViewById(R.id.btn_scan_apps);
		Button btnScanDir = (Button) findViewById(R.id.btn_scan_dir);
		Button btnExport = (Button) findViewById(R.id.btn_export_report);
		Button btnEmergency = (Button) findViewById(R.id.btn_emergency);
		Button btnGrantAll = (Button) findViewById(R.id.btn_grant_all);
		Button btnShizuku = (Button) findViewById(R.id.btn_shizuku);
		Button btnMonitor = (Button) findViewById(R.id.btn_monitor);
		Button btnPreset = (Button) findViewById(R.id.btn_preset);
		Button btnRoot = (Button) findViewById(R.id.btn_root);
		Button btnWhitelist = (Button) findViewById(R.id.btn_whitelist);
		Button btnCloudflare = (Button) findViewById(R.id.btn_cloudflare);
		Button btnAboutPrivacy = (Button) findViewById(R.id.btn_about_privacy);
		btnUpdateRules = (Button) findViewById(R.id.btn_update_rules);
		btnAccessibility = (Button) findViewById(R.id.btn_accessibility);
		tvTerminalOutput = (TextView) findViewById(R.id.tv_terminal_output);
		tvDeviceInfo = (TextView) findViewById(R.id.tv_device_info);
		etTerminalCommand = (EditText) findViewById(R.id.et_terminal_command);
		navProtection = (TextView) findViewById(R.id.nav_protection);
		navPermissions = (TextView) findViewById(R.id.nav_permissions);
		navTerminal = (TextView) findViewById(R.id.nav_terminal);
		navDevice = (TextView) findViewById(R.id.nav_device);
		btnPermAllFiles = (Button) findViewById(R.id.btn_perm_all_files);
		btnPermNotifications = (Button) findViewById(R.id.btn_perm_notifications);
		btnPermOverlay = (Button) findViewById(R.id.btn_perm_overlay);
		btnPermAccessibility = (Button) findViewById(R.id.btn_perm_accessibility);
		btnPermUsage = (Button) findViewById(R.id.btn_perm_usage);
		btnPermShizuku = (Button) findViewById(R.id.btn_perm_shizuku);
		btnPermRoot = (Button) findViewById(R.id.btn_perm_root);
		if (tvTerminalOutput != null) {
			tvTerminalOutput.setMovementMethod(new ScrollingMovementMethod());
			tvTerminalOutput.setText(TerminalSessionStore.loadOutput(this));
			String interrupted = TerminalSessionStore.consumeInterruptedMessage(this);
			if (!interrupted.isEmpty()) {
				setTerminalOutput(tvTerminalOutput.getText().toString() + interrupted);
			}
		}
		setupBottomNavigation();

		btnStart.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				if (GuardService.isActive()) {
					Toast.makeText(
						MainActivity.this,
						"防护已开启，要关闭请长按这个按钮",
						Toast.LENGTH_SHORT
					).show();
					return;
				}
				startService(new Intent(MainActivity.this, GuardService.class));
				applyProtectionState(true);
				Toast.makeText(
					MainActivity.this,
					"运行审核已启动：脚本会先暂停检查",
					Toast.LENGTH_LONG
				).show();
			}
		});
		btnStart.setOnLongClickListener(new View.OnLongClickListener() {
			@Override
			public boolean onLongClick(View v) {
				if (!GuardService.isActive()) return true;
				GuardService.requestStop(MainActivity.this);
				applyProtectionState(false);
				Toast.makeText(MainActivity.this, "防护已关闭", Toast.LENGTH_SHORT).show();
				return true;
			}
		});

		btnScanFile.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
				intent.setType("*/*");
				intent.addCategory(Intent.CATEGORY_OPENABLE);
				try {
					startActivityForResult(Intent.createChooser(intent, "选择要扫描的文件"), PICK_FILE_REQUEST);
				} catch (Exception e) {
					Toast.makeText(MainActivity.this, getString(R.string.j_001), Toast.LENGTH_SHORT).show();
				}
			}
		});

		btnScanApps.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { scanInstalledApps(); }
		});

		btnScanDir.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				ensureStoragePermission(new Runnable() {
					@Override
					public void run() { scanDownloadDir(); }
				});
			}
		});

		btnUpdateRules.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { updateRuleLibrary(true); }
		});

		btnExport.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { exportScanReport(); }
		});

		btnEmergency.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openEmergencyConsole(); }
		});

		btnGrantAll.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { grantAllPermissions(); }
		});

		btnShizuku.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openShizukuPanel(); }
		});

		btnMonitor.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openMonitorPanel(); }
		});

		btnPreset.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openPresetPanel(); }
		});

		btnRoot.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openRootPanel(); }
		});

		btnWhitelist.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openWhitelistPanel(); }
		});

		btnCloudflare.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				requestCloudflareVerification(new Runnable() {
					@Override
					public void run() {
						refreshOnlineScanVersion();
					}
				});
			}
		});

		btnAboutPrivacy.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openAboutPrivacyPanel(); }
		});

		final Button btnInstallModule = (Button) findViewById(R.id.btn_install_module);
		if (btnInstallModule != null) {
			btnInstallModule.setOnClickListener(new View.OnClickListener() {
				@Override
				public void onClick(View v) { installLspModule(btnInstallModule); }
			});
		}

		btnAccessibility.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				try {
					startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
					Toast.makeText(MainActivity.this, getString(R.string.j_002), Toast.LENGTH_LONG).show();
				} catch (Exception e) {
					Toast.makeText(MainActivity.this, getString(R.string.j_003), Toast.LENGTH_SHORT).show();
				}
			}
		});
		setupPermissionButtons();
		setupTerminal();

		// 注册 Shizuku 授权回调
		try {
			Shizuku.addRequestPermissionResultListener(shizukuListener);
		} catch (Throwable ignored) {
		}
		try {
			Stellar.INSTANCE.addRequestPermissionResultListener(stellarListener);
		} catch (Throwable ignored) {
		}

		if (fromConsoleTrigger) {
			mainHandler.postDelayed(new Runnable() {
				@Override
				public void run() { openEmergencyConsoleAndFinish(); }
			}, 300);
		}

		if (!fromConsoleTrigger) {
			fetchNotice();
			installCachedRules();
			installCachedRemoteConfig();
			applyOnlineScanVersion(ScanVersionClient.loadCached(this));
			mainHandler.postDelayed(new Runnable() {
				@Override
				public void run() { updateRuleLibrary(false); }
			}, 2500);
			mainHandler.postDelayed(new Runnable() {
				@Override
				public void run() { applyPrivilegedPermissions(false); }
			}, 3000);
			mainHandler.postDelayed(new Runnable() {
				@Override
				public void run() { maybeShowRandomPackageChoice(); }
			}, 2800);
		}
	}

	private void maybeShowRandomPackageChoice() {
		if (isFinishing() || isDestroyed()) return;
		if (!RandomPackageInstaller.shouldPrompt(this)) return;
		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.j_004))
			.setMessage(
				"是否使用随机包名安装一个独立副本？\n\n"
					+ "不随机：直接使用当前应用，不额外安装。\n"
					+ "随机：先授权 Shizuku / Stellar / Root，"
					+ "再安装独立副本。\n\n"
					+ "随机包名在构建时生成，副本安装后仍可正常接收特征库更新。"
			)
			.setPositiveButton("随机包名安装", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					requestRandomPackageInstall();
				}
			})
			.setNegativeButton("不随机，直接使用", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					RandomPackageInstaller.chooseStandard(MainActivity.this);
				}
			})
			.setCancelable(false)
			.show();
	}

	private void requestRandomPackageInstall() {
		if (!PrivilegedExecutor.canExecute()) {
			pendingRandomPackageInstall = true;
			new AlertDialog.Builder(this)
				.setTitle(getString(R.string.j_005))
				.setMessage(
					"随机包名安装需要先获得 Shizuku、Stellar 或 Root。\n"
						+ "授权成功后会自动继续安装。"
				)
				.setPositiveButton("去授权", new DialogInterface.OnClickListener() {
					@Override
					public void onClick(DialogInterface dialog, int which) {
						openShizukuPanel();
					}
				})
				.setNegativeButton("返回主界面", null)
				.show();
			return;
		}
		installRandomPackageCopy();
	}

	private void installRandomPackageCopy() {
		if (randomPackageInstallRunning || !PrivilegedExecutor.canExecute()) return;
		randomPackageInstallRunning = true;
		pendingRandomPackageInstall = false;
		Toast.makeText(
			this,
			"正在通过 " + PrivilegedExecutor.currentMode() + " 安装随机包名副本…",
			Toast.LENGTH_LONG
		).show();
		RandomPackageInstaller.installBundled(
			this,
			new RandomPackageInstaller.Callback() {
				@Override
				public void onFinished(final boolean success, final String message) {
					randomPackageInstallRunning = false;
					if (isFinishing() || isDestroyed()) return;
					new AlertDialog.Builder(MainActivity.this)
						.setTitle(success ? getString(R.string.j_006) : getString(R.string.j_007))
						.setMessage(message)
						.setPositiveButton("知道了", null)
						.show();
				}
			}
		);
	}

	private void applyPrivilegedPermissions(final boolean showResult) {
		if (privilegedPermissionSetupRunning || privilegedPermissionSetupApplied) return;
		if (!PrivilegedExecutor.canExecute()) return;
		privilegedPermissionSetupRunning = true;
		new Thread(new Runnable() {
			@Override
			public void run() {
				final PrivilegedExecutor.Result result =
					PrivilegedPermissionSetup.apply(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						privilegedPermissionSetupRunning = false;
						privilegedPermissionSetupApplied = result.success;
						if (showResult || result.success) {
							Toast.makeText(
								MainActivity.this,
								result.success
									? "已通过 " + result.mode + " 开启无障碍、悬浮窗、所有文件和通知权限"
									: "自动权限配置失败：" + result.output,
								Toast.LENGTH_LONG
							).show();
						}
						refreshStatus();
					}
				});
			}
		}).start();
	}

	private void installCachedRules() {
		refreshRuleStatus("正在加载规则缓存…");
		new Thread(new Runnable() {
			@Override
			public void run() {
				final RuleUpdater.UpdateResult result = RuleUpdater.installCached(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						refreshRuleStatus(result.success ? result.message : "当前使用内置特征库");
					}
				});
			}
		}).start();
	}

	private void verifyAppIntegrity() {
		new Thread(new Runnable() {
			@Override
			public void run() {
				final AppIntegrityClient.Result result =
					AppIntegrityClient.verify(MainActivity.this);
				if (!result.tampered) return;
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						if (isFinishing()) return;
						Intent intent = new Intent(
							MainActivity.this,
							IntegrityBlockActivity.class
						);
						intent.putExtra(IntegrityBlockActivity.EXTRA_MESSAGE, result.message);
						intent.putExtra(
							IntegrityBlockActivity.EXTRA_DOWNLOAD_URL,
							result.downloadUrl
						);
						startActivity(intent);
						finish();
					}
				});
			}
		}, "app-integrity-check").start();
	}

	private void installCachedRemoteConfig() {
		new Thread(new Runnable() {
			@Override
			public void run() {
				RemoteConfigClient.installCached(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() { applyRemoteVersionBadge(); }
				});
			}
		}).start();
	}

	private void updateRemoteConfig() {
		if (remoteConfigRunning) return;
		remoteConfigRunning = true;
		new Thread(new Runnable() {
			@Override
			public void run() {
				final RemoteConfigClient.UpdateResult result =
					RemoteConfigClient.fetchAndInstall(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						remoteConfigRunning = false;
						applyRemoteVersionBadge();
						if (result.challengeRequired) {
							requestCloudflareVerification(new Runnable() {
								@Override
								public void run() {
									updateRemoteConfig();
								}
							});
						}
					}
				});
			}
		}).start();
	}

	private void applyRemoteVersionBadge() {
		if (tvVersionBadge == null) return;
		tvVersionBadge.setText(RemoteConfigClient.displayVersion(this));
	}

	private void refreshOnlineScanVersion() {
		if (scanVersionRefreshing) return;
		scanVersionRefreshing = true;
		new Thread(new Runnable() {
			@Override
			public void run() {
				final ScanVersionClient.VersionInfo info =
					ScanVersionClient.refresh(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						scanVersionRefreshing = false;
						applyOnlineScanVersion(info);
						if (info.challengeRequired) {
							requestCloudflareVerification(new Runnable() {
								@Override
								public void run() {
									refreshOnlineScanVersion();
								}
							});
						}
					}
				});
			}
		}).start();
	}

	private void applyOnlineScanVersion(ScanVersionClient.VersionInfo info) {
		if (tvOnlineScanStatus == null) return;
		String version = info != null && !info.onlineVersion.isEmpty()
			? info.onlineVersion
			: ScanVersionClient.displayVersion(this);
		tvOnlineScanStatus.setText(getString(R.string.msg_online_scan, version));
	}

	private void updateRuleLibrary(final boolean manual) {
		if (ruleUpdateRunning) {
			if (manual) Toast.makeText(this, getString(R.string.j_008), Toast.LENGTH_SHORT).show();
			return;
		}
		ruleUpdateRunning = true;
		if (btnUpdateRules != null) btnUpdateRules.setEnabled(false);
		if (manual) {
			Toast.makeText(this, getString(R.string.j_009), Toast.LENGTH_SHORT).show();
			refreshRuleStatus("正在检查云端特征库…");
		}
		new Thread(new Runnable() {
			@Override
			public void run() {
				final RuleUpdater.UpdateResult result = RuleUpdater.fetchAndInstall(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						ruleUpdateRunning = false;
						if (btnUpdateRules != null) btnUpdateRules.setEnabled(true);
						refreshRuleStatus(result.message);
						if (result.challengeRequired) {
							requestCloudflareVerification(new Runnable() {
								@Override
								public void run() {
									updateRuleLibrary(manual);
								}
							});
							return;
						}
						refreshOnlineScanVersion();
						if (manual) {
							new AlertDialog.Builder(MainActivity.this)
								.setTitle(result.success ? getString(R.string.j_010) : getString(R.string.j_011))
								.setMessage(result.statusText()
									+ "\n\n" + result.message)
								.setPositiveButton("我知道了", null)
								.show();
						} else if (result.success && result.updated) {
							Toast.makeText(
								MainActivity.this,
								"本地特征库已更新到 " + result.version,
								Toast.LENGTH_LONG
							).show();
						}
					}
				});
			}
		}).start();
	}

	private void refreshRuleStatus(String message) {
		if (tvRuleStatus == null) return;
		StringBuilder text = new StringBuilder();
		text.append("本地特征库：").append(VirusRules.getRuleVersion())
			.append("  ·  ").append(VirusRules.getRuleCount()).append(" 条")
			.append("  ·  黑名单 ").append(VirusRules.getBlacklistCount()).append(" 条")
			.append(VirusRules.isRemoteRules() ? "（联网规则）" : "（内置规则）");
		long last = RuleUpdater.lastUpdateTime(this);
		if (last > 0) {
			text.append("\n上次更新：")
				.append(new SimpleDateFormat("yyyy-MM-dd HH:mm", Locale.getDefault())
					.format(new Date(last)));
		}
		if (message != null && !message.isEmpty()) {
			text.append("\n").append(message);
		}
		tvRuleStatus.setText(text.toString());
	}

	private void setupBottomNavigation() {
		if (navProtection == null) return;
		navProtection.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { selectBottomTab(0); }
		});
		navPermissions.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { selectBottomTab(1); }
		});
		navTerminal.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { selectBottomTab(2); }
		});
		navDevice.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { selectBottomTab(3); }
		});
		selectBottomTab(TerminalSessionStore.selectedTab(this));
	}

	private void selectBottomTab(int tab) {
		TerminalSessionStore.setSelectedTab(this, tab);
		int[] sections = {
			R.id.section_protection,
			R.id.section_permissions,
			R.id.section_terminal,
			R.id.section_device
		};
		TextView[] navs = {
			navProtection,
			navPermissions,
			navTerminal,
			navDevice
		};
		for (int i = 0; i < sections.length; i++) {
			View section = findViewById(sections[i]);
			if (section != null) {
				section.setVisibility(i == tab ? View.VISIBLE : View.GONE);
			}
			if (navs[i] != null) {
				navs[i].setTextColor(i == tab
					? EmergencyUi.GREEN
					: EmergencyUi.INK3);
				navs[i].setCompoundDrawableTintList(android.content.res.ColorStateList.valueOf(
					i == tab ? EmergencyUi.GREEN : EmergencyUi.INK3));
				navs[i].setTypeface(
					null,
					i == tab
						? android.graphics.Typeface.BOLD
						: android.graphics.Typeface.NORMAL
				);
				navs[i].setBackground(i == tab
					? getResources().getDrawable(R.drawable.bg_glass_selected, getTheme())
					: null);
			}
		}
		if (tab == 1) refreshPermissionCards();
		if (tab == 3) refreshDeviceInfo();
	}

	private void setupPermissionButtons() {
		if (btnPermAllFiles == null) return;
		btnPermAllFiles.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openManageAllFilesSettings(); }
		});
		btnPermNotifications.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				if (Build.VERSION.SDK_INT >= 33) {
					requestPermissions(
						new String[]{Manifest.permission.POST_NOTIFICATIONS},
						GRANT_ALL_REQUEST
					);
				} else {
					openAppSettings();
				}
			}
		});
		btnPermOverlay.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				try {
					startActivity(new Intent(
						Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
						Uri.parse("package:" + getPackageName())
					));
				} catch (Exception e) {
					openAppSettings();
				}
			}
		});
		btnPermAccessibility.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				try {
					startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
				} catch (Exception e) {
					openAppSettings();
				}
			}
		});
		btnPermUsage.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) {
				try {
					startActivity(new Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS));
				} catch (Exception e) {
					openAppSettings();
				}
			}
		});
		btnPermShizuku.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openShizukuPanel(); }
		});
		btnPermRoot.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { openRootPanel(); }
		});
		findViewById(R.id.btn_perm_app_settings).setOnClickListener(
			new View.OnClickListener() {
				@Override
				public void onClick(View v) { openAppSettings(); }
			}
		);
	}

	private void setupTerminal() {
		if (etTerminalCommand == null) return;
		findViewById(R.id.btn_terminal_run).setOnClickListener(
			new View.OnClickListener() {
				@Override
				public void onClick(View v) { runTerminalCommand(); }
			}
		);
		findViewById(R.id.btn_terminal_clear).setOnClickListener(
			new View.OnClickListener() {
				@Override
				public void onClick(View v) {
					if (tvTerminalOutput != null) {
						setTerminalOutput("甜瓜终端已就绪。");
					}
				}
			}
		);
		findViewById(R.id.btn_device_refresh).setOnClickListener(
			new View.OnClickListener() {
				@Override
				public void onClick(View v) { refreshDeviceInfo(); }
			}
		);
	}

	private void runTerminalCommand() {
		if (etTerminalCommand == null || tvTerminalOutput == null) return;
		final String command = etTerminalCommand.getText().toString().trim();
		if (command.isEmpty()) {
			Toast.makeText(this, getString(R.string.j_012), Toast.LENGTH_SHORT).show();
			return;
		}
		etTerminalCommand.setText("");
		TerminalSessionStore.begin(this, command);
		setTerminalOutput(
			tvTerminalOutput.getText().toString()
				+ "\n\n$ " + command + "\n"
		);
		appendTerminal("正在检查命令和脚本…\n");
		new Thread(new Runnable() {
			@Override
			public void run() {
				preflightTerminal(command);
			}
		}, "tfj-ui-terminal").start();
	}

	private void preflightTerminal(final String command) {
		try {
			RuntimeScriptGuard.Result commandCheck =
				RuntimeScriptGuard.preflightCommand(this, command);
			if (commandCheck.blocked) {
				appendTerminalBlocked(
					"命令运行前检查未通过，已阻止：\n" + commandCheck.reason
				);
				return;
			}
			List<String> paths = RuntimeScriptGuard.extractScriptPaths(command);
			if (paths.isEmpty()) {
				appendTerminalRun(PrivilegedExecutor.runUserCommand(command));
				return;
			}
			for (String path : paths) {
				byte[] data = RuntimeScriptGuard.readPathBytes(path);
				if (data == null) {
					appendTerminalBlocked(
						"无法读取脚本，已阻止运行：\n" + path
					);
					return;
				}
				RuntimeScriptGuard.Result local =
					RuntimeScriptGuard.inspectData(path, data);
				byte[] cloudPayload = local.inspectionData == null
					? data
					: local.inspectionData;
				ScriptGuardClient.ScanResult cloud =
					ScriptGuardClient.scanForRuntime(
						cloudPayload,
						new File(path).getName()
					);
				if (cloud.challengeRequired) {
					TerminalSessionStore.complete(this);
					pendingTerminalCommand = command;
					mainHandler.post(new Runnable() {
						@Override
						public void run() {
							requestCloudflareVerification(new Runnable() {
								@Override
								public void run() {
									if (etTerminalCommand != null
										&& pendingTerminalCommand != null) {
										etTerminalCommand.setText(pendingTerminalCommand);
										pendingTerminalCommand = null;
										runTerminalCommand();
									}
								}
							});
						}
					});
					return;
				}
				if (local.blocked || (cloud.online && cloud.dangerous)) {
					StringBuilder reason = new StringBuilder();
					reason.append("脚本运行前检查未通过，已阻止：\n").append(path);
					if (local.blocked) {
						reason.append("\n").append(local.reason);
						if (local.decodeLayers > 0) {
							reason.append("\n已解开嵌套包装：")
								.append(local.decodeLayers)
								.append(" 层");
						}
						if (!local.details.isEmpty()) {
							reason.append("\n").append(joinStrings(local.details));
						}
					}
					if (cloud.online && cloud.dangerous) {
						reason.append("\n云端：")
							.append(cloud.riskLevel)
							.append(" ")
							.append(cloud.riskScore)
							.append(" 分");
						if (!cloud.tags.isEmpty()) {
							reason.append("，").append(joinStrings(cloud.tags));
						}
					}
					appendTerminalBlocked(reason.toString());
					return;
				}
			}
			appendTerminalRun(PrivilegedExecutor.runUserCommand(command));
		} catch (Throwable error) {
			String message = error.getMessage();
			appendTerminalBlocked(
				"终端安全预检异常，命令没有执行：\n"
					+ (message == null ? error.getClass().getSimpleName() : message)
			);
		}
	}

	private void appendTerminalRun(final PrivilegedExecutor.Result result) {
		mainHandler.post(new Runnable() {
			@Override
			public void run() {
				if (tvTerminalOutput == null) {
					TerminalSessionStore.saveOutput(
						MainActivity.this,
						TerminalSessionStore.loadOutput(MainActivity.this)
							+ "\n" + result.output
					);
					TerminalSessionStore.complete(MainActivity.this);
					return;
				}
				setTerminalOutput(
					tvTerminalOutput.getText().toString() + "\n" + result.output
				);
				TerminalSessionStore.complete(MainActivity.this);
			}
		});
	}

	private void appendTerminalBlocked(final String text) {
		mainHandler.post(new Runnable() {
			@Override
			public void run() {
				if (tvTerminalOutput != null) {
					setTerminalOutput(
						tvTerminalOutput.getText().toString() + "\n" + text
					);
				}
				TerminalSessionStore.complete(MainActivity.this);
				new AlertDialog.Builder(MainActivity.this)
					.setTitle(getString(R.string.j_013))
					.setMessage(text)
					.setPositiveButton("知道了", null)
					.show();
			}
		});
	}

	private void appendTerminal(final String text) {
		mainHandler.post(new Runnable() {
			@Override
			public void run() {
				if (tvTerminalOutput != null) {
					setTerminalOutput(tvTerminalOutput.getText().toString() + text);
				}
			}
		});
	}

	private void setTerminalOutput(String value) {
		String limited = TerminalSessionStore.limitOutput(value);
		if (tvTerminalOutput != null) {
			tvTerminalOutput.setText(limited);
			final TextView output = tvTerminalOutput;
			output.post(new Runnable() {
				@Override
				public void run() {
					scrollTerminalTextToEnd(output);
				}
			});
		}
		TerminalSessionStore.saveOutput(this, limited);
	}

	/** 只滚动输出框。滚动父布局会把整页终端卷出屏幕。 */
	private void scrollTerminalTextToEnd(TextView output) {
		if (output == null) return;
		try {
			android.text.Layout layout = output.getLayout();
			if (layout == null) return;
			int lineCount = layout.getLineCount();
			if (lineCount <= 0) return;
			int lastLine = lineCount - 1;
			int contentBottom = layout.getLineTop(lastLine);
			contentBottom += layout.getLineDescent(lastLine);
			int visible = output.getHeight()
				- output.getCompoundPaddingTop()
				- output.getCompoundPaddingBottom();
			int scroll = Math.max(0, contentBottom - Math.max(visible, 0));
			output.scrollTo(0, scroll);
		} catch (RuntimeException ignored) {
			// 这一行度量失败时保持页面原位，不能把终端页弄没。
		}
	}

	private void refreshPermissionCards() {
		if (btnPermAllFiles == null) return;
		boolean allFiles = Build.VERSION.SDK_INT < 30
			|| Environment.isExternalStorageManager();
		boolean notifications = Build.VERSION.SDK_INT < 33
			|| checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
				== PackageManager.PERMISSION_GRANTED;
		boolean overlay = Settings.canDrawOverlays(this);
		boolean accessibility = EmergencyAccessibilityService.isEnabled(this);
		boolean usage = false;
		try {
			AppOpsManager ops = (AppOpsManager) getSystemService(APP_OPS_SERVICE);
			usage = ops.checkOpNoThrow(
				AppOpsManager.OPSTR_GET_USAGE_STATS,
				android.os.Process.myUid(),
				getPackageName()
			) == AppOpsManager.MODE_ALLOWED;
		} catch (Throwable ignored) {
		}
		setPermissionButton(btnPermAllFiles, "所有文件访问", allFiles);
		setPermissionButton(btnPermNotifications, "通知权限", notifications);
		setPermissionButton(btnPermOverlay, "悬浮窗权限", overlay);
		setPermissionButton(btnPermAccessibility, "无障碍服务", accessibility);
		setPermissionButton(btnPermUsage, "使用情况访问", usage);
		setPermissionButton(btnPermShizuku, "Shizuku / Stellar", ShizukuHelper.isReady());
		setPermissionButton(btnPermRoot, "Root 状态", RootShell.peekGranted());
		if (!RootShell.cacheFresh()) {
			new Thread(new Runnable() {
				@Override
				public void run() {
					final boolean granted = RootShell.hasRootGranted();
					mainHandler.post(new Runnable() {
						@Override
						public void run() {
							setPermissionButton(btnPermRoot, "Root 状态", granted);
							refreshDeviceInfo();
						}
					});
				}
			}).start();
		}
	}

	private void setPermissionButton(Button button, String name, boolean granted) {
		if (button == null) return;
		button.setText(getString(granted ? R.string.perm_granted : R.string.perm_not_granted, name));
		button.setTextColor(granted ? EmergencyUi.GREEN : EmergencyUi.RED_DARK);
		button.setCompoundDrawableTintList(android.content.res.ColorStateList.valueOf(
			granted ? EmergencyUi.GREEN : EmergencyUi.RED));
	}

	private void openAppSettings() {
		try {
			startActivity(new Intent(
				Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
				Uri.parse("package:" + getPackageName())
			));
		} catch (Exception e) {
			Toast.makeText(this, getString(R.string.j_014), Toast.LENGTH_SHORT).show();
		}
	}

	private void refreshDeviceInfo() {
		if (tvDeviceInfo == null) return;
		StringBuilder info = new StringBuilder();
		info.append("设备名称：").append(Build.MANUFACTURER).append(" ").append(Build.MODEL).append("\n");
		info.append("品牌：").append(Build.BRAND).append("\n");
		info.append("设备代号：").append(Build.DEVICE).append("\n");
		info.append("Android 版本：").append(Build.VERSION.RELEASE).append("\n");
		info.append("API 等级：").append(Build.VERSION.SDK_INT).append("\n");
		info.append("系统构建：").append(Build.DISPLAY).append("\n");
		info.append("CPU 架构：").append(Arrays.toString(Build.SUPPORTED_ABIS)).append("\n");
		info.append("安全补丁：").append(Build.VERSION.SECURITY_PATCH).append("\n");
		info.append("提权通道：").append(PrivilegedExecutor.currentMode()).append("\n");
		info.append("Shizuku：").append(ShizukuHelper.isReady() ? "已就绪" : "未就绪").append("\n");
		info.append("Root：").append(RootShell.statusLine()).append("\n");
		info.append("应用版本：").append(getString(R.string.app_version_base)).append("\n");
		info.append("系统指纹：").append(Build.FINGERPRINT);
		tvDeviceInfo.setText(info.toString());
	}

	/** 仅更新状态卡的外观：文字、图标、背景色。不涉及任何防护逻辑。 */
	private void applyProtectionState(boolean running) {
		tvStatus.setText(running ? getString(R.string.j_015) : getString(R.string.j_016));
		if (tvStatusHint != null) {
			tvStatusHint.setText(running
				? "脚本先暂停并检查；危险时弹窗选择放行、拦截或删除。关闭请长按下方按钮"
				: "启动实时监控，在脚本运行前冻结、检查并拦截危险行为");
		}
		if (ivStatusIcon != null) {
			ivStatusIcon.setImageResource(running
				? R.drawable.ic_shield_check_w
				: R.drawable.ic_shield_alert_w);
		}
		if (heroCard != null) {
			heroCard.setBackgroundResource(running
				? R.drawable.bg_hero_on
				: R.drawable.bg_hero_off);
		}
		View start = findViewById(R.id.btn_start);
		if (start instanceof Button) {
			((Button) start).setText(running ? getString(R.string.j_017) : getString(R.string.j_018));
		}
	}

	private boolean installingModule;

	private void installLspModule(final Button button) {
		if (installingModule || button == null) return;
		installingModule = true;
		button.setEnabled(false);
		Toast.makeText(this, "正在安装甜瓜模块…", Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				final LspModuleInstaller.Outcome outcome =
					LspModuleInstaller.install(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						installingModule = false;
						if (isFinishing()) return;
						button.setEnabled(true);
						new AlertDialog.Builder(MainActivity.this)
							.setTitle(outcome.success ? "模块已安装" : "模块没装上")
							.setMessage(outcome.message)
							.setPositiveButton("知道了", null)
							.show();
					}
				});
			}
		}, "tfj-lsp-install").start();
	}

	@Override
	protected void onResume() {
		super.onResume();
		if (pendingRandomPackageInstall && PrivilegedExecutor.canExecute()) {
			installRandomPackageCopy();
		}
		RuntimeInterceptionManager.showCurrentPromptIfNeeded(this);
		applyProtectionState(GuardService.isActive());
		refreshStatus();
		refreshPermissionCards();
		refreshDeviceInfo();
		applyRemoteVersionBadge();
		if (tvOnlineScanStatus != null) {
			tvOnlineScanStatus.setText(
				"在线查杀：" + ScanVersionClient.displayVersion(this)
			);
		}
		if (RemoteConfigClient.shouldCheck(this)) updateRemoteConfig();
		mainHandler.postDelayed(new Runnable() {
			@Override
			public void run() { applyPrivilegedPermissions(false); }
		}, 800);
	}

	private void refreshStatus() {
		if (btnAccessibility != null) {
			boolean on = EmergencyAccessibilityService.isEnabled(this);
			btnAccessibility.setText(on
				? "无障碍救机已开启（点击进入设置）"
				: "开启无障碍救机（全局 7 次音量下键唤醒）");
		}
		// 补一次 Shizuku binder 请求：先开 App 后开 Shizuku 也能连上
		boolean alive = ShizukuHelper.ensureBinder(this);
		android.util.Log.i("TFJ", "refreshStatus shizukuAlive=" + alive + " perm=" + ShizukuHelper.hasPermission());
		// 授权到位后把真后台按键监听挂起来
		if (ShizukuHelper.isReady()) {
			InputKeyWatcher.start(this);
		}
	}

	@Override
	protected void onDestroy() {
		try {
			Shizuku.removeRequestPermissionResultListener(shizukuListener);
		} catch (Throwable ignored) {
		}
		try {
			Stellar.INSTANCE.removeRequestPermissionResultListener(stellarListener);
		} catch (Throwable ignored) {
		}
		super.onDestroy();
	}

	// ==========================================
	// 一键批量申请本应用权限
	// Android 不允许应用替自己静默勾选权限，这里把所有缺的权限一次列出来，
	// 系统会在一个流程里连着问，你点一次入口即可。
	// ==========================================
	private void grantAllPermissions() {
		List<String> missing = new ArrayList<String>();
		if (Build.VERSION.SDK_INT < 30) {
			if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
				missing.add(Manifest.permission.READ_EXTERNAL_STORAGE);
			}
			if (checkSelfPermission(Manifest.permission.WRITE_EXTERNAL_STORAGE) != PackageManager.PERMISSION_GRANTED) {
				missing.add(Manifest.permission.WRITE_EXTERNAL_STORAGE);
			}
		}
		if (Build.VERSION.SDK_INT >= 33
			&& checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
			missing.add("android.permission.POST_NOTIFICATIONS");
		}

		if (missing.isEmpty()) {
			showExtraPermissionGuide();
		} else {
			requestPermissions(missing.toArray(new String[missing.size()]), GRANT_ALL_REQUEST);
		}
	}

	/** 运行时权限之外的引导：Shizuku 授权、无障碍、悬浮窗。 */
	private void showExtraPermissionGuide() {
		boolean allFiles = Build.VERSION.SDK_INT < 30
			|| Environment.isExternalStorageManager();
		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.j_019))
			.setMessage("运行时权限已处理完。\n\n还需按需开启：\n"
				+ "1) Shizuku 授权：" + ShizukuHelper.statusText() + "\n"
				+ "2) 无障碍：" + (EmergencyAccessibilityService.isEnabled(this) ? "已开启" : "未开启") + "\n"
				+ "3) 悬浮窗：" + (Settings.canDrawOverlays(this) ? "已允许" : "未允许") + "\n\n"
				+ "4) 所有文件访问：" + (allFiles ? "已允许" : "未允许") + "\n\n"
				+ "点「下一步」逐项处理。")
			.setPositiveButton("下一步", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) { guidedGrant(); }
			})
			.setNegativeButton("关闭", null)
			.show();
	}

	private void guidedGrant() {
		if (!PrivilegedExecutor.canExecute()) {
			openShizukuPanel();
			return;
		}

		if (!Settings.canDrawOverlays(this)) {
			try {
				Intent i = new Intent(Settings.ACTION_MANAGE_OVERLAY_PERMISSION,
					Uri.parse("package:" + getPackageName()));
				startActivity(i);
				return;
			} catch (Exception ignored) {
			}
		}

		if (Build.VERSION.SDK_INT >= 30 && !Environment.isExternalStorageManager()) {
			openManageAllFilesSettings();
			return;
		}

		if (!EmergencyAccessibilityService.isEnabled(this)) {
			try {
				startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
				Toast.makeText(this, getString(R.string.j_021), Toast.LENGTH_LONG).show();
				return;
			} catch (Exception ignored) {
			}
		}

		Toast.makeText(this, getString(R.string.j_022), Toast.LENGTH_LONG).show();
	}

	@Override
	public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
		super.onRequestPermissionsResult(requestCode, permissions, grantResults);
		if (requestCode == STORAGE_REQUEST) {
			boolean granted = grantResults.length > 0 && grantResults[0] == PackageManager.PERMISSION_GRANTED;
			if (granted && storageCallback != null) storageCallback.run();
			else Toast.makeText(this, getString(R.string.j_023), Toast.LENGTH_LONG).show();
			return;
		}
		if (requestCode == GRANT_ALL_REQUEST) {
			int ok = 0;
			for (int r : grantResults) if (r == PackageManager.PERMISSION_GRANTED) ok++;
			Toast.makeText(this, "已授权 " + ok + "/" + grantResults.length + " 项", Toast.LENGTH_LONG).show();
			showExtraPermissionGuide();
		}
	}

	// ==========================================
	// Shizuku / Stellar 兼容特权面板
	// ==========================================
	private void openShizukuPanel() {
		boolean stellarAlive = StellarPrivilegeHelper.ensureBinder(this);
		boolean stellarPerm = stellarAlive && StellarPrivilegeHelper.hasPermission();
		boolean shizukuAlive = !stellarAlive && ShizukuHelper.ensureBinder(this);
		boolean shizukuPerm = shizukuAlive && ShizukuHelper.hasPermission();
		boolean alive = stellarAlive || shizukuAlive;
		boolean perm = stellarPerm || shizukuPerm;
		boolean stellarInstalled = StellarManagerHelper.isInstalled(this);
		String stellarVersion = StellarManagerHelper.installedVersion(this);

		StringBuilder sb = new StringBuilder();
		sb.append("活动通道：")
			.append(stellarAlive ? "Stellar" : shizukuAlive ? "Shizuku" : "无")
			.append("\n");
		sb.append("授权状态：").append(perm ? "已授权" : "未授权").append("\n");
		sb.append("Stellar 服务：")
			.append(stellarAlive ? "在线" : "未连接")
			.append(stellarAlive ? "，API " + StellarPrivilegeHelper.version() : "")
			.append("\n");
		sb.append("Shizuku 兼容：")
			.append(shizukuAlive ? "在线，API " + ShizukuHelper.version() : "未连接")
			.append("\n");
		sb.append("Stellar Manager：")
			.append(stellarInstalled ? "已安装 v" + stellarVersion : "未安装")
			.append("\n\n");
		sb.append("用途说明：\n");
		sb.append("· 免 root 以 shell 身份执行 pm / am 命令\n");
		sb.append("· 冻结、停止、清数据、卸载应用\n");
		sb.append("· 兼容原版 Shizuku 和 Stellar 特权服务\n");
		sb.append("· 本身不具备 root 能力，只是借用已启动的 ADB/root 服务\n\n");
		sb.append("注意：Stellar 是独立管理器，必须安装后通过无线调试或 root 启动服务。");

		AlertDialog.Builder b = new AlertDialog.Builder(this)
			.setTitle("Shizuku / Stellar 特权通道")
			.setMessage(sb.toString())
			.setNegativeButton("关闭", null);

		if (stellarAlive && !stellarPerm) {
			b.setPositiveButton("申请 Stellar 授权", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					boolean sent = StellarPrivilegeHelper.requestPermission();
					Toast.makeText(MainActivity.this,
						sent ? "已弹出授权请求，请点允许" : "授权请求发送失败",
						Toast.LENGTH_LONG).show();
				}
			});
		} else if (shizukuAlive && !shizukuPerm) {
			b.setPositiveButton("申请 Shizuku 授权", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					boolean sent = ShizukuHelper.requestPermission();
					Toast.makeText(MainActivity.this,
						sent ? "已弹出授权请求，请点允许" : "授权请求发送失败",
						Toast.LENGTH_LONG).show();
				}
			});
		} else if (!alive) {
			b.setPositiveButton(
				stellarInstalled ? "打开 Stellar" : "安装内置 Stellar",
				new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					openOrInstallStellar();
				}
			});
		} else {
			b.setPositiveButton("打开 Stellar", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					openOrInstallStellar();
				}
			});
		}
		if (alive) {
			b.setNeutralButton("执行测试命令", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					runPrivileged("特权通道测试", "id");
				}
			});
		}
		b.show();
	}

	private void openOrInstallStellar() {
		String result = StellarManagerHelper.installBundled(this);
		if (result != null) {
			Toast.makeText(this, result, Toast.LENGTH_LONG).show();
		}
	}

	// ==========================================
	// 系统监控面板
	// ==========================================
	private void openMonitorPanel() {
		final AlertDialog d = new AlertDialog.Builder(this)
			.setTitle("📊 系统监控")
			.setMessage(getString(R.string.j_026))
			.setPositiveButton("清理后台", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					new Thread(new Runnable() {
						@Override
						public void run() {
							final PrivilegedExecutor.Result r = SystemMonitor.clearBackground();
							mainHandler.post(new Runnable() {
								@Override
								public void run() {
									new AlertDialog.Builder(MainActivity.this)
										.setTitle(getString(R.string.j_027))
										.setMessage(getString(R.string.msg_channel_body, r.mode, r.output))
										.setPositiveButton("知道了", null)
										.show();
								}
							});
						}
					}).start();
				}
			})
			.setNegativeButton("关闭", null)
			.create();
		d.show();

		new Thread(new Runnable() {
			@Override
			public void run() {
				final String report = SystemMonitor.buildReport(MainActivity.this);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						if (d.isShowing()) d.setMessage(report);
					}
				});
			}
		}).start();
	}

	// ==========================================
	// 本地脚本白名单（仅保存在设备）
	// ==========================================
	private void openWhitelistPanel() {
		final List<WhitelistStore.Entry> entries = WhitelistStore.entries(this);
		String message = entries.isEmpty()
			? "当前没有白名单条目。\n\n白名单命中后，脚本不会冻结，也不会被本地或云端规则阻止。"
			: "当前共有 " + entries.size() + " 条白名单。\n\n"
				+ "白名单命中后，脚本不会冻结，也不会被本地或云端规则阻止。";
		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.j_028))
			.setMessage(message)
			.setPositiveButton(getString(R.string.j_029), new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					showWhitelistAddChoice();
				}
			})
			.setNeutralButton("管理 / 删除", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					showWhitelistEntries();
				}
			})
			.setNegativeButton("关闭", null)
			.show();
	}

	private void showWhitelistAddChoice() {
		final String[] choices = {
			"选择脚本文件（按 SHA-256，推荐）",
			"输入单个文件路径",
			"输入目录及其全部子路径"
		};
		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.j_029))
			.setItems(choices, new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					if (which == 0) {
						Intent intent = new Intent(Intent.ACTION_GET_CONTENT);
						intent.setType("*/*");
						intent.addCategory(Intent.CATEGORY_OPENABLE);
						try {
							startActivityForResult(
								Intent.createChooser(intent, "选择要加入白名单的脚本"),
								PICK_WHITELIST_FILE_REQUEST
							);
						} catch (Exception e) {
							Toast.makeText(
								MainActivity.this,
								getString(R.string.j_001),
								Toast.LENGTH_SHORT
							).show();
						}
					} else {
						openWhitelistPathDialog(which == 2);
					}
				}
			})
			.setNegativeButton("取消", null)
			.show();
	}

	private void openWhitelistPathDialog(final boolean directory) {
		final EditText input = new EditText(this);
		input.setSingleLine(true);
		input.setHint(directory
			? "/sdcard/Download/example-folder"
			: "/sdcard/Download/example.sh");
		int padding = (int) (16 * getResources().getDisplayMetrics().density);
		LinearLayout container = new LinearLayout(this);
		container.setOrientation(LinearLayout.VERTICAL);
		container.setPadding(padding, padding, padding, 0);
		TextView help = new TextView(this);
		help.setText(directory
			? "将允许该目录及目录下所有脚本。请只填写你完全控制的目录。"
			: "将只允许这一个精确路径，不会自动允许同目录其他脚本。");
		help.setTextColor(EmergencyUi.INK2);
		help.setTextSize(13);
		help.setLineSpacing(4, 1f);
		container.addView(help);
		container.addView(input);

		final AlertDialog dialog = new AlertDialog.Builder(this)
			.setTitle(directory ? getString(R.string.j_030) : getString(R.string.j_031))
			.setView(container)
			.setPositiveButton("下一步", null)
			.setNegativeButton("取消", null)
			.create();
		dialog.setOnShowListener(new DialogInterface.OnShowListener() {
			@Override
			public void onShow(DialogInterface unused) {
				dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(
					new View.OnClickListener() {
						@Override
						public void onClick(View v) {
							String path = WhitelistStore.normalizePath(
								input.getText().toString()
							);
							if (!path.startsWith("/") || "/".equals(path)) {
								Toast.makeText(
									MainActivity.this,
									"请输入有效绝对路径，不能直接放行根目录 /",
									Toast.LENGTH_LONG
								).show();
								return;
							}
							dialog.dismiss();
							confirmWhitelistEntry(
								WhitelistStore.KIND_PATH,
								path,
								"",
								directory
							);
						}
					}
				);
			}
		});
		dialog.show();
	}

	private void confirmWhitelistEntry(
		final String kind,
		final String value,
		final String label,
		final boolean directory
	) {
		final String target = WhitelistStore.KIND_HASH.equals(kind)
			? "脚本「" + (label.isEmpty() ? "未命名脚本" : label) + "」"
			: (directory ? "目录「" + value + "」" : "路径「" + value + "」");
		new AlertDialog.Builder(this)
			.setTitle("⚠️ 第 1/3 次确认")
			.setMessage("你正在把 " + target
				+ " 加入本地白名单。\n\n"
				+ "白名单命中后会跳过本地规则、云端复核和运行冻结。"
				+ "如果这是格机、破坏、窃密或来源不明的脚本，设备可能直接受损。")
			.setPositiveButton("我明白，继续", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					showWhitelistConfirmStepTwo(kind, value, label, directory, target);
				}
			})
			.setNegativeButton("取消", null)
			.show();
	}

	private void showWhitelistConfirmStepTwo(
		final String kind,
		final String value,
		final String label,
		final boolean directory,
		final String target
	) {
		final CheckBox confirm = new CheckBox(this);
		confirm.setText(getString(R.string.j_033));
		confirm.setTextColor(EmergencyUi.INK);
		int padding = (int) (16 * getResources().getDisplayMetrics().density);
		confirm.setPadding(padding, padding, padding, 0);

		final AlertDialog dialog = new AlertDialog.Builder(this)
			.setTitle("⚠️ 第 2/3 次确认")
			.setMessage(getString(R.string.confirm_allow_dir, target))
			.setView(confirm)
			.setPositiveButton("继续最后确认", null)
			.setNegativeButton("取消", null)
			.create();
		dialog.setOnShowListener(new DialogInterface.OnShowListener() {
			@Override
			public void onShow(DialogInterface unused) {
				dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(
					new View.OnClickListener() {
						@Override
						public void onClick(View v) {
							if (!confirm.isChecked()) {
								Toast.makeText(
									MainActivity.this,
									"必须先勾选风险确认",
									Toast.LENGTH_LONG
								).show();
								return;
							}
							dialog.dismiss();
							showWhitelistConfirmStepThree(
								kind,
								value,
								label,
								directory,
								target
							);
						}
					}
				);
			}
		});
		dialog.show();
	}

	private void showWhitelistConfirmStepThree(
		final String kind,
		final String value,
		final String label,
		final boolean directory,
		final String target
	) {
		final EditText phrase = new EditText(this);
		phrase.setSingleLine(true);
		phrase.setHint("请输入：ALLOW");
		int padding = (int) (16 * getResources().getDisplayMetrics().density);
		LinearLayout container = new LinearLayout(this);
		container.setOrientation(LinearLayout.VERTICAL);
		container.setPadding(padding, padding, padding, 0);
		TextView help = new TextView(this);
		help.setText(getString(R.string.msg_last_step, target));
		help.setTextColor(EmergencyUi.INK2);
		help.setTextSize(13);
		container.addView(help);
		container.addView(phrase);

		final AlertDialog dialog = new AlertDialog.Builder(this)
			.setTitle("⚠️ 第 3/3 次确认")
			.setView(container)
			.setPositiveButton("写入白名单", null)
			.setNegativeButton("取消", null)
			.create();
		dialog.setOnShowListener(new DialogInterface.OnShowListener() {
			@Override
			public void onShow(DialogInterface unused) {
				dialog.getButton(AlertDialog.BUTTON_POSITIVE).setOnClickListener(
					new View.OnClickListener() {
						@Override
						public void onClick(View v) {
							if (!"ALLOW".contentEquals(phrase.getText().toString().trim())) {
								Toast.makeText(
									MainActivity.this,
									"确认词不正确，未写入白名单",
									Toast.LENGTH_LONG
								).show();
								return;
							}
							boolean added = WhitelistStore.KIND_HASH.equals(kind)
								? WhitelistStore.addHash(MainActivity.this, value, label)
								: WhitelistStore.addPath(MainActivity.this, value, directory);
							if (!added) {
								Toast.makeText(
									MainActivity.this,
									"白名单保存失败",
									Toast.LENGTH_LONG
								).show();
								return;
							}
							dialog.dismiss();
							Toast.makeText(
								MainActivity.this,
								"已写入本地白名单",
								Toast.LENGTH_LONG
							).show();
							openWhitelistPanel();
						}
					}
				);
			}
		});
		dialog.show();
	}

	private void showWhitelistEntries() {
		final List<WhitelistStore.Entry> entries = WhitelistStore.entries(this);
		if (entries.isEmpty()) {
			Toast.makeText(this, getString(R.string.j_036), Toast.LENGTH_SHORT).show();
			return;
		}
		final String[] labels = new String[entries.size()];
		for (int i = 0; i < entries.size(); i++) {
			WhitelistStore.Entry entry = entries.get(i);
			labels[i] = entry.displayTitle() + "\n" + entry.displayValue();
		}
		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.j_037))
			.setItems(labels, new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					confirmRemoveWhitelistEntry(entries.get(which));
				}
			})
			.setNegativeButton("关闭", null)
			.show();
	}

	private void confirmRemoveWhitelistEntry(final WhitelistStore.Entry entry) {
		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.j_038))
			.setMessage(entry.displayTitle() + "\n\n" + entry.displayValue())
			.setPositiveButton("确认移除", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					WhitelistStore.remove(MainActivity.this, entry);
					Toast.makeText(
						MainActivity.this,
						"已移出本地白名单",
						Toast.LENGTH_SHORT
					).show();
					showWhitelistEntries();
				}
			})
			.setNegativeButton("取消", null)
			.show();
	}

	// ==========================================
	// 预设命令面板
	// ==========================================
	private void openPresetPanel() {
		final String[] names = {
			"查看身份（id）",
			"电池信息",
			"顶层 Activity",
			"内存概况",
			"已冻结（停用）应用列表",
			"清理后台进程",
			"系统属性（品牌/型号/版本）"
		};
		final String[] cmds = {
			"id",
			"dumpsys battery",
			"dumpsys activity activities | grep -m1 mResumedActivity",
			"dumpsys meminfo | head -20",
			"pm list packages -d",
			"am kill-all",
			"getprop ro.product.brand; getprop ro.product.model; getprop ro.build.version.release"
		};

		new AlertDialog.Builder(this)
			.setTitle("⚡ 预设命令")
			.setMessage(getString(R.string.msg_current_channel, PrivilegedExecutor.currentMode()))
			.setItems(names, new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					runPrivileged(names[which], cmds[which]);
				}
			})
			.setNegativeButton("关闭", null)
			.show();
	}

	private void runPrivileged(final String title, final String command) {
		if (!PrivilegedExecutor.canExecute()) {
			new AlertDialog.Builder(this)
				.setTitle(getString(R.string.j_040))
				.setMessage(PrivilegedExecutor.noPrivilegeHint())
				.setPositiveButton("知道了", null)
				.show();
			return;
		}
		Toast.makeText(this, getString(R.string.msg_executing, title), Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				final PrivilegedExecutor.Result r = PrivilegedExecutor.run(command);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						new AlertDialog.Builder(MainActivity.this)
							.setTitle(title)
							.setMessage(getString(R.string.msg_channel_body, r.mode, r.output))
							.setPositiveButton("知道了", null)
							.show();
					}
				});
			}
		}).start();
	}

	private void runUserPrivileged(final String title, final String command) {
		if (!PrivilegedExecutor.canExecute()) {
			new AlertDialog.Builder(this)
				.setTitle(getString(R.string.j_040))
				.setMessage(PrivilegedExecutor.noPrivilegeHint())
				.setPositiveButton("知道了", null)
				.show();
			return;
		}
		Toast.makeText(this, getString(R.string.j_041), Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				final PrivilegedExecutor.Result r =
					PrivilegedExecutor.runUserCommand(command);
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						new AlertDialog.Builder(MainActivity.this)
							.setTitle(r.success ? title : getString(R.string.j_042))
							.setMessage(getString(R.string.msg_channel_body, r.mode, r.output))
							.setPositiveButton("知道了", null)
							.show();
					}
				});
			}
		}).start();
	}

	// ==========================================
	// 导出扫描报告
	// ==========================================
	private void exportScanReport() {
		Toast.makeText(this, getString(R.string.j_043), Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				final List<AppScanner.AppInfo> all = AppScanner.scanAll(MainActivity.this);
				final List<AppScanner.AppInfo> risky = AppScanner.riskyOnly(all);

				StringBuilder sb = new StringBuilder();
				SimpleDateFormat fmt = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.getDefault());
				sb.append("甜瓜防护助手 扫描报告\n");
				sb.append("时间：").append(fmt.format(new Date())).append("\n");
				sb.append("提权通道：").append(PrivilegedExecutor.currentMode()).append("\n");
				sb.append("应用总数：").append(all.size()).append("\n");
				sb.append("风险应用：").append(risky.size()).append("\n");
				sb.append("------------------------------\n");
					for (AppScanner.AppInfo info : risky) {
						sb.append("[").append(info.level).append("] ").append(info.label).append("\n");
						sb.append("包名：").append(info.packageName).append("\n");
						sb.append("类型：").append(info.systemApp ? "系统应用" : "第三方").append("\n");
						sb.append("可调试：").append(info.debuggable ? "是" : "否").append("\n");
						sb.append("风险评分：").append(info.score).append("\n");
						sb.append("已授予高危权限：").append(info.shortPerms()).append("\n");
						sb.append("风险依据：").append(info.shortRiskReasons()).append("\n\n");
				}

				final String path = writeReport(sb.toString());
				final int totalCount = all.size();
				final int riskyCount = risky.size();
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						if (path == null) {
							Toast.makeText(MainActivity.this, getString(R.string.j_044), Toast.LENGTH_LONG).show();
						} else {
							new AlertDialog.Builder(MainActivity.this)
								.setTitle(getString(R.string.j_045))
								.setMessage(getString(R.string.export_result_summary,
										String.valueOf(totalCount), String.valueOf(riskyCount), path))
								.setPositiveButton("知道了", null)
								.show();
						}
					}
				});
			}
		}).start();
	}

	private String writeReport(String content) {
		String name = "甜瓜扫描报告_"
			+ new SimpleDateFormat("yyyyMMdd_HHmmss", Locale.getDefault()).format(new Date())
			+ ".txt";
		// 先尝试公共 Download 目录，失败再退回应用专属目录
		File[] candidates = {
			Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS),
			getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS)
		};
		for (File dir : candidates) {
			if (dir == null) continue;
			try {
				if (!dir.exists()) dir.mkdirs();
				File f = new File(dir, name);
				FileOutputStream fos = new FileOutputStream(f);
				OutputStreamWriter w = new OutputStreamWriter(fos, "UTF-8");
				w.write(content);
				w.flush();
				w.close();
				fos.close();
				return f.getAbsolutePath();
			} catch (Exception ignored) {
			}
		}
		return null;
	}

	// ==========================================
	// 紧急救机：音量键触发
	// ==========================================
	@Override
	public boolean onKeyDown(int keyCode, KeyEvent event) {
		if (keyCode == KeyEvent.KEYCODE_VOLUME_DOWN) {
			long now = System.currentTimeMillis();
			if (now - lastVolDownAt > VOLUME_WINDOW_MS) volDownCount = 0;
			lastVolDownAt = now;
			volDownCount++;
			if (volDownCount == VOLUME_TRIGGER_COUNT) {
				openEmergencyConsole();
			}
			if (volDownCount >= VOLUME_PURGE_COUNT) {
				volDownCount = 0;
				EmergencyPurge.trigger(this, "前台音量键 1.5 秒 10 连按");
			}
			// 计数期间消费音量键，避免连续按压把媒体音量拉满
			return true;
		}
		return super.onKeyDown(keyCode, event);
	}

	private void openEmergencyConsole() {
		Toast.makeText(this, "🚨 调出紧急救机控制台", Toast.LENGTH_SHORT).show();
		new EmergencyConsole(this).show();
	}

	/** 由按键/通知唤起时使用：控制台关闭后自动退出这个临时界面。 */
	private void openEmergencyConsoleAndFinish() {
		new EmergencyConsole(this)
			.setOnDismissListener(new DialogInterface.OnDismissListener() {
				@Override
				public void onDismiss(DialogInterface dialog) {
					finish();
				}
			})
			.show();
	}

	// ==========================================
	// 扫描全部已安装应用（静态风险评估）
	// ==========================================
	private void scanInstalledApps() {
		Toast.makeText(this, getString(R.string.j_047), Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
				public void run() {
					final List<AppScanner.AppInfo> all = AppScanner.scanAll(MainActivity.this);
					final List<AppScanner.AppInfo> risky = AppScanner.riskyOnly(all);
					Collections.sort(risky, new java.util.Comparator<AppScanner.AppInfo>() {
						@Override
						public int compare(AppScanner.AppInfo left, AppScanner.AppInfo right) {
							if (left.score != right.score) {
								return right.score - left.score;
							}
							return left.label.compareToIgnoreCase(right.label);
						}
					});
					mainHandler.post(new Runnable() {
					@Override
					public void run() { showAppScanResult(all, risky); }
				});
			}
		}).start();
	}

	private void showAppScanResult(final List<AppScanner.AppInfo> all, final List<AppScanner.AppInfo> risky) {
		if (risky.isEmpty()) {
				new AlertDialog.Builder(this)
					.setTitle("✅ 应用扫描完成")
					.setMessage("共检测 " + all.size()
						+ " 个应用，未发现达到风险评估阈值的第三方应用。\n\n"
						+ "系统组件已单独识别，不因厂商预置权限计入风险；"
						+ "普通相机、定位、联系人和存储权限不会再直接判为高风险。")
				.setIcon(android.R.drawable.ic_dialog_info)
				.setPositiveButton("我知道了", null)
				.show();
			return;
		}

		final String[] names = new String[risky.size()];
		for (int i = 0; i < risky.size(); i++) {
			AppScanner.AppInfo info = risky.get(i);
			names[i] = info.label + "（" + info.level + " · " + info.score + "）\n"
				+ info.packageName;
		}

		new AlertDialog.Builder(this)
			.setTitle(getString(R.string.risky_apps_title, String.valueOf(risky.size())))
			.setMessage(getString(R.string.j_049)
				+ "仅为本地静态评估，不代表一定是病毒。")
			.setItems(names, new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					showAppDetail(risky.get(which));
				}
			})
			.setNegativeButton("关闭", null)
			.show();
	}

	private void showAppDetail(AppScanner.AppInfo info) {
		StringBuilder sb = new StringBuilder();
		sb.append("应用名称：").append(info.label).append("\n");
		sb.append("包名：").append(info.packageName).append("\n");
		sb.append("类型：").append(info.systemApp ? "系统应用" : "第三方应用").append("\n");
		sb.append("可调试：").append(info.debuggable ? "是（风险）" : "否").append("\n");
			sb.append("风险评分：").append(info.score).append("（").append(info.level).append("）\n");
			sb.append("风险依据：\n");
			if (info.riskReasons.isEmpty()) {
				sb.append("无\n");
			} else {
				for (String reason : info.riskReasons) {
					sb.append("· ").append(reason).append("\n");
				}
			}
			sb.append("\n已授予的高危权限：\n");
			if (info.dangerousPerms.isEmpty()) {
				sb.append("无");
			} else {
				for (String p : info.dangerousPerms) {
					sb.append("· ").append(p).append("\n");
				}
			}
			java.util.List<String> ungranted = new ArrayList<String>();
			for (String permission : info.requestedDangerousPerms) {
				if (!info.dangerousPerms.contains(permission)) {
					ungranted.add(permission);
				}
			}
			if (!ungranted.isEmpty()) {
				sb.append("\n已申请但尚未授予：\n");
				for (String permission : ungranted) {
					sb.append("· ").append(permission).append("\n");
				}
			}
		new AlertDialog.Builder(this)
			.setTitle(info.label)
			.setMessage(sb.toString())
			.setPositiveButton("知道了", null)
			.show();
	}

	// ==========================================
	// 自动扫描下载目录中的脚本/文本文件
	// ==========================================
	private void scanDownloadDir() {
		Toast.makeText(this, getString(R.string.j_050), Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				final StringBuilder hits = new StringBuilder();
				final int[] scanned = {0};
				final int[] cloudScanned = {0};
				final int[] cloudFailed = {0};
				final int[] whitelisted = {0};
				final boolean[] anyDanger = {false};

				File dir = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
				File[] files = dir.listFiles();
				if (files != null) {
					for (File file : files) {
						if (!file.isFile()) continue;
						String lower = file.getName().toLowerCase();
						boolean extOk = false;
						for (String ext : SCAN_EXT) {
							if (lower.endsWith(ext)) { extOk = true; break; }
						}
						if (!extOk) continue;
						scanned[0]++;
						try {
							byte[] data = readFileBytesLimited(file, ScriptGuardClient.MAX_UPLOAD_BYTES);
							String digest = VirusRules.sha256Hex(data);
							if (WhitelistStore.isAllowed(
								MainActivity.this,
								digest,
								file.getAbsolutePath()
							)) {
								whitelisted[0]++;
								continue;
							}
							if (VirusRules.isBlacklistedHash(digest)) {
								anyDanger[0] = true;
								hits.append("【").append(file.getName()).append("】\n");
								hits.append("SHA-256 黑名单命中：").append(digest).append("\n\n");
								continue;
							}
							String content = new String(data, StandardCharsets.UTF_8);
							List<String> lines = VirusRules.findDangerLines(content, 150);
							ScriptGuardClient.ScanResult cloud = null;
							if (cloudScanned[0] < MAX_CLOUD_DIR_SCANS) {
								cloud = ScriptGuardClient.scan(data, file.getName());
								cloudScanned[0]++;
								if (!cloud.online) cloudFailed[0]++;
							}
							boolean cloudDanger = cloud != null && cloud.online && cloud.dangerous;
							if (!lines.isEmpty() || cloudDanger) {
								anyDanger[0] = true;
								hits.append("【").append(file.getName()).append("】\n");
								for (String line : lines) hits.append(line).append("\n");
								if (cloudDanger) {
									hits.append("云端危险标签：")
										.append(joinStrings(cloud.tags)).append("\n");
									for (String rule : cloud.ruleDetails) {
										hits.append("· ").append(rule).append("\n");
									}
								}
								hits.append("\n");
							}
						} catch (Exception ignored) {
						}
					}
				}

				final int scannedCount = scanned[0];
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						if (!anyDanger[0]) {
							new AlertDialog.Builder(MainActivity.this)
								.setTitle("✅ 目录扫描完成")
								.setMessage("共扫描 " + scannedCount + " 个脚本文件，未发现高危特征。\n"
									+ "云端深度扫描：" + cloudScanned[0] + " 个"
									+ (whitelisted[0] > 0
										? "，本地白名单跳过 " + whitelisted[0] + " 个"
										: "")
									+ (cloudFailed[0] > 0
										? "，其中 " + cloudFailed[0] + " 个已回退本地规则"
										: ""))
								.setPositiveButton("我知道了", null)
								.show();
						} else {
							new AlertDialog.Builder(MainActivity.this)
								.setTitle("⚠️ 下载目录发现高危脚本")
								.setMessage("扫描 " + scannedCount + " 个文件：\n\n" + hits.toString()
									+ "\n云端深度扫描：" + cloudScanned[0] + " 个"
									+ (whitelisted[0] > 0
										? "，本地白名单跳过 " + whitelisted[0] + " 个"
										: "")
									+ (cloudFailed[0] > 0
										? "，其中 " + cloudFailed[0] + " 个已回退本地规则"
										: "")
									+ "\n建议删除来源不明的文件。")
								.setIcon(android.R.drawable.stat_sys_warning)
								.setPositiveButton("我知道了", null)
								.show();
						}
					}
				});
			}
		}).start();
	}

	private byte[] readFileBytesLimited(File file, long maxBytes) throws Exception {
		FileInputStream fis = new FileInputStream(file);
		ByteArrayOutputStream baos = new ByteArrayOutputStream();
		byte[] buffer = new byte[8192];
		int len;
		long total = 0;
		while ((len = fis.read(buffer)) != -1) {
			baos.write(buffer, 0, len);
			total += len;
			if (total > maxBytes) {
				fis.close();
				throw new IllegalArgumentException("文件超过 20 MiB");
			}
		}
		fis.close();
		return baos.toByteArray();
	}

	private byte[] readUriBytesLimited(Uri uri, long maxBytes) throws Exception {
		InputStream input = getContentResolver().openInputStream(uri);
		if (input == null) throw new IllegalArgumentException("无法打开文件");
		ByteArrayOutputStream output = new ByteArrayOutputStream();
		byte[] buffer = new byte[8192];
		int read;
		long total = 0;
		try {
			while ((read = input.read(buffer)) != -1) {
				output.write(buffer, 0, read);
				total += read;
				if (total > maxBytes) {
					throw new IllegalArgumentException("文件超过 20 MiB");
				}
			}
		} finally {
			input.close();
		}
		return output.toByteArray();
	}

	private static String joinStrings(List<String> values) {
		StringBuilder sb = new StringBuilder();
		for (int i = 0; i < values.size(); i++) {
			if (i > 0) sb.append(", ");
			sb.append(values.get(i));
		}
		return sb.toString();
	}

	// ==========================================
	// 临时 root 状态检测 + 一次性提权命令面板
	// ==========================================
	private void openRootPanel() {
		Toast.makeText(this, "正在检测 root 状态…", Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				final boolean granted = RootShell.hasRootGranted();
				final boolean su = RootShell.suBinaryExists();
				final String backend = RootShell.describe();
				mainHandler.post(new Runnable() {
					@Override
					public void run() { showRootPanel(su, granted, backend); }
				});
			}
		}).start();
	}

	private void showRootPanel(boolean su, final boolean granted, String backend) {
		StringBuilder status = new StringBuilder();
		status.append("su 程序：").append(su ? "存在" : "未发现（当前未 root）").append("\n");
		status.append("提权授权：").append(granted ? "已授权 (uid=0)" : "未授权/不可用").append("\n");
		status.append("Root 实现：").append(backend == null ? "不可用" : backend).append("\n");
		status.append("Shizuku：").append(ShizukuHelper.statusText()).append("\n\n");
		status.append("说明：本应用不能凭空获取 root。传统面具的 su 在 /sbin/su，");
		status.append("新版面具在 /debug_ramdisk/su。请在面具管理器里允许本应用，只弹一次。");
		status.append("隐藏后的管理器包名是随机的，清理后台时会按它的配置保住。");
		status.append("MT 管理器走 root 执行脚本时，会先经过本应用再运行。");

		final EditText input = new EditText(this);
		input.setHint("输入 root 命令，例如 id");
		input.setSingleLine(true);
		LinearLayout container = new LinearLayout(this);
		container.setOrientation(LinearLayout.VERTICAL);
		int pad = (int) (16 * getResources().getDisplayMetrics().density);
		container.setPadding(pad, pad, pad, 0);
		container.addView(input);

		new AlertDialog.Builder(this)
			.setTitle("🔑 临时 Root")
			.setMessage(status.toString())
			.setView(container)
			.setPositiveButton("执行（临时提权）", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					final String cmd = input.getText().toString().trim();
					if (cmd.length() == 0) {
						Toast.makeText(MainActivity.this, getString(R.string.j_055), Toast.LENGTH_SHORT).show();
						return;
					}
					runUserPrivileged("命令执行结果", cmd);
				}
			})
			.setNegativeButton("关闭", null)
			.show();
	}

	// ==========================================
	// 存储权限（下载目录扫描用）
	// ==========================================
	private void ensureStoragePermission(final Runnable onGranted) {
		if (Build.VERSION.SDK_INT >= 30) {
			if (Environment.isExternalStorageManager()) {
				onGranted.run();
			} else {
				storageCallback = onGranted;
				openManageAllFilesSettings();
			}
			return;
		}
		if (checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED) {
			onGranted.run();
			return;
		}
		storageCallback = onGranted;
		requestPermissions(new String[]{Manifest.permission.READ_EXTERNAL_STORAGE}, STORAGE_REQUEST);
	}

	private void openManageAllFilesSettings() {
		Intent intent = new Intent(
			Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION,
			Uri.parse("package:" + getPackageName())
		);
		try {
			startActivityForResult(intent, MANAGE_STORAGE_REQUEST);
		} catch (Exception first) {
			try {
				startActivityForResult(
					new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION),
					MANAGE_STORAGE_REQUEST
				);
			} catch (Exception second) {
				storageCallback = null;
				Toast.makeText(
					this,
					"无法打开所有文件访问设置，请在系统设置中手动允许",
					Toast.LENGTH_LONG
				).show();
			}
		}
	}

	private Runnable storageCallback;

	// ==========================================
	// 开屏公益广告与倒计时逻辑（保留原样）
	// ==========================================
	private void showCharityAd() {
		final Dialog adDialog = new Dialog(this, android.R.style.Theme_Black_NoTitleBar_Fullscreen);
		adDialog.requestWindowFeature(Window.FEATURE_NO_TITLE);

		android.widget.FrameLayout frameLayout = new android.widget.FrameLayout(this);

		ImageView imageView = new ImageView(this);
		imageView.setScaleType(ImageView.ScaleType.CENTER_CROP);
		try {
			imageView.setImageResource(R.drawable.ad_image);
		} catch (Exception e) {
			imageView.setBackgroundColor(Color.GRAY);
		}
		frameLayout.addView(imageView);

		final TextView tvSkip = new TextView(this);
		tvSkip.setText("跳过 2s");
		tvSkip.setTextColor(Color.WHITE);
		tvSkip.setTextSize(16);
		tvSkip.setBackgroundColor(Color.parseColor("#80000000"));
		tvSkip.setPadding(30, 15, 30, 15);

		android.widget.FrameLayout.LayoutParams params = new android.widget.FrameLayout.LayoutParams(
		android.widget.FrameLayout.LayoutParams.WRAP_CONTENT,
		android.widget.FrameLayout.LayoutParams.WRAP_CONTENT);
		params.gravity = Gravity.TOP | Gravity.END;
		params.setMargins(0, 60, 40, 0);
		tvSkip.setLayoutParams(params);

		frameLayout.addView(tvSkip);
		adDialog.setContentView(frameLayout);

		tvSkip.setOnClickListener(new View.OnClickListener() {
			@Override
			public void onClick(View v) { adDialog.dismiss(); }
		});

		final Handler adHandler = new Handler();
		adHandler.post(new Runnable() {
			int countdown = 2;

			@Override
			public void run() {
				if (countdown > 0) {
					tvSkip.setText(getString(R.string.msg_skip_seconds, String.valueOf(countdown)));
					countdown--;
					adHandler.postDelayed(this, 1000);
				} else {
					tvSkip.setText("跳过 0s");
					if (adDialog.isShowing()) adDialog.dismiss();
				}
			}
		});

		adDialog.show();

		Window window = adDialog.getWindow();
		if (window != null) {
			window.setLayout(WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.MATCH_PARENT);
			window.setFlags(WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE, WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE);
		}
	}

	// ==========================================
	// 公告（保留原样）
	// ==========================================
	private void fetchNotice() {
		new Thread(new Runnable() {
			@Override
			public void run() {
				try {
					URL url = new URL(NOTICE_URL);
					HttpURLConnection conn = (HttpURLConnection) url.openConnection();
					conn.setRequestMethod("GET");
					conn.setConnectTimeout(5000);
					conn.setReadTimeout(5000);

					if (conn.getResponseCode() == 200) {
						InputStream is = conn.getInputStream();
						BufferedReader br = new BufferedReader(new InputStreamReader(is, "UTF-8"));
						final StringBuilder noticeText = new StringBuilder();
						String line;
						while ((line = br.readLine()) != null) {
							noticeText.append(line).append("\n");
						}
						br.close();

						final String finalNotice = noticeText.toString().trim();
						if (!finalNotice.isEmpty()) {
							mainHandler.post(new Runnable() {
								@Override
								public void run() { showNoticeDialog(finalNotice); }
							});
						}
					}
					conn.disconnect();
				} catch (Exception e) {
					e.printStackTrace();
				}
			}
		}).start();
	}

	private void openAboutPrivacyPanel() {
		final String[] entries = {
			"更新日志",
			"云端隐私说明",
			"APK SHA-256 与签名指纹",
			"第三方开源许可"
		};
		new AlertDialog.Builder(this)
			.setCustomTitle(EmergencyUi.header(
				this,
				R.drawable.ic_info,
				false,
				"关于甜瓜防格",
				"版本 " + getString(R.string.app_version_base)
			))
			.setAdapter(
				EmergencyUi.menuAdapter(
					this,
					entries,
					new int[]{
						R.drawable.ic_update,
						R.drawable.ic_shield_check_w,
						R.drawable.ic_info,
						R.drawable.ic_db
					},
					null
				),
				new DialogInterface.OnClickListener() {
					@Override
					public void onClick(DialogInterface dialog, int which) {
						if (which == 0) showChangelogDialog();
						else if (which == 1) showCloudPrivacyDialog();
						else if (which == 2) showVerificationInfo();
						else showThirdPartyLicenses();
					}
				}
			)
			.setNegativeButton("关闭", null)
			.show();
	}

	private void showChangelogDialog() {
		new AlertDialog.Builder(this)
			.setCustomTitle(EmergencyUi.header(
				this,
				R.drawable.ic_update,
				false,
				"更新日志",
				"当前版本 " + getString(R.string.app_version_base)
			))
			.setMessage(getString(R.string.changelog_2_6_1))
			.setPositiveButton("我知道了", null)
			.show();
	}

	private void showCloudPrivacyDialog() {
		new AlertDialog.Builder(this)
			.setCustomTitle(EmergencyUi.header(
				this,
				R.drawable.ic_shield_check_w,
				false,
				"云端隐私说明",
				"在线查杀会处理哪些数据"
			))
			.setMessage(getString(R.string.cloud_privacy_statement))
			.setPositiveButton("我知道了", null)
			.show();
	}

	private void showThirdPartyLicenses() {
		StringBuilder content = new StringBuilder();
		try {
			content.append(readAssetText("STELLAR_NOTICE.txt"));
			content.append("\n\n完整许可证：\n\n");
			content.append(readAssetText("licenses/Stellar-MPL-2.0.txt"));
		} catch (Exception e) {
			content.append("第三方许可说明读取失败：").append(e.getMessage());
		}
		new AlertDialog.Builder(this)
			.setCustomTitle(EmergencyUi.header(
				this,
				R.drawable.ic_db,
				false,
				"第三方开源许可",
				"Stellar · MPL-2.0"
			))
			.setMessage(content.toString())
			.setPositiveButton("关闭", null)
			.show();
	}

	private String readAssetText(String path) throws Exception {
		InputStream input = getAssets().open(path);
		ByteArrayOutputStream output = new ByteArrayOutputStream();
		byte[] buffer = new byte[4096];
		int read;
		while ((read = input.read(buffer)) != -1) {
			output.write(buffer, 0, read);
		}
		input.close();
		return output.toString("UTF-8");
	}

	private void showVerificationInfo() {
		Toast.makeText(this, "正在计算 APK 校验信息…", Toast.LENGTH_SHORT).show();
		new Thread(new Runnable() {
			@Override
			public void run() {
				String certificate = signingCertificateSha256();
				String apkHash = sha256File(getPackageCodePath());
				final StringBuilder message = new StringBuilder();
				message.append("应用版本：")
					.append(getString(R.string.app_version_base))
					.append("\n\n签名证书 SHA-256：\n")
					.append(certificate.isEmpty() ? "获取失败" : certificate)
					.append("\n\nAPK 文件 SHA-256：\n")
					.append(apkHash.isEmpty() ? "计算失败" : apkHash)
					.append("\n\n校验信息用于确认安装包与签名未被篡改，可与你下载页面公布的值进行比对。");
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						new AlertDialog.Builder(MainActivity.this)
							.setCustomTitle(EmergencyUi.header(
								MainActivity.this,
								R.drawable.ic_info,
								false,
								"APK 校验信息",
								"SHA-256 与签名指纹"
							))
							.setMessage(message.toString())
							.setPositiveButton("关闭", null)
							.show();
					}
				});
			}
		}).start();
	}

	private String signingCertificateSha256() {
		try {
			PackageInfo info = getPackageManager().getPackageInfo(
				getPackageName(),
				PackageManager.GET_SIGNATURES
			);
			if (info.signatures == null || info.signatures.length == 0) return "";
			Signature signature = info.signatures[0];
			byte[] digest = MessageDigest.getInstance("SHA-256")
				.digest(signature.toByteArray());
			return colonHex(digest);
		} catch (Exception e) {
			return "";
		}
	}

	private String sha256File(String path) {
		InputStream input = null;
		try {
			MessageDigest digest = MessageDigest.getInstance("SHA-256");
			input = new FileInputStream(path);
			byte[] buffer = new byte[8192];
			int read;
			while ((read = input.read(buffer)) != -1) {
				digest.update(buffer, 0, read);
			}
			return plainHex(digest.digest());
		} catch (Exception e) {
			return "";
		} finally {
			if (input != null) {
				try { input.close(); } catch (Exception ignored) {}
			}
		}
	}

	private static String colonHex(byte[] bytes) {
		StringBuilder sb = new StringBuilder(bytes.length * 3);
		for (int i = 0; i < bytes.length; i++) {
			if (i > 0) sb.append(':');
			sb.append(String.format(Locale.US, "%02X", bytes[i] & 0xff));
		}
		return sb.toString();
	}

	private static String plainHex(byte[] bytes) {
		StringBuilder sb = new StringBuilder(bytes.length * 2);
		for (byte value : bytes) {
			sb.append(String.format(Locale.US, "%02x", value & 0xff));
		}
		return sb.toString();
	}

	private void showNoticeDialog(String content) {
		if (content.length() > 500) {
			content = content.substring(0, 500) + "...\n\n(内容过长已截断)";
		}
		AlertDialog.Builder builder = new AlertDialog.Builder(this);
		builder.setTitle("📢 甜瓜官方公告");
		builder.setMessage(content);
	builder.setIcon(android.R.drawable.ic_dialog_info);
		builder.setPositiveButton("我知道了", null);
		builder.show();
	}

	// ==========================================
	// 单文件扫描：本地 VirusRules + ScriptGuard 云端深度扫描
	// ==========================================
	@Override
	protected void onActivityResult(int requestCode, int resultCode, Intent data) {
		super.onActivityResult(requestCode, resultCode, data);
		if (requestCode == CLOUDFLARE_CHALLENGE_REQUEST) {
			final Runnable retry = cloudflareRetry;
			cloudflareRetry = null;
			if (resultCode == RESULT_OK && retry != null) {
				Toast.makeText(this, getString(R.string.j_060), Toast.LENGTH_SHORT).show();
				mainHandler.post(retry);
			} else {
				String message = data == null
					? ""
					: data.getStringExtra(CloudflareChallengeActivity.EXTRA_ERROR);
				Toast.makeText(
					this,
					message == null || message.isEmpty()
						? "未完成 Cloudflare 验证"
						: message,
					Toast.LENGTH_LONG
				).show();
			}
			return;
		}
		if (requestCode == MANAGE_STORAGE_REQUEST) {
			boolean granted = Build.VERSION.SDK_INT < 30
				|| Environment.isExternalStorageManager();
			if (granted && storageCallback != null) {
				Runnable callback = storageCallback;
				storageCallback = null;
				callback.run();
			} else {
				storageCallback = null;
				Toast.makeText(
					this,
					"未允许所有文件访问，无法扫描下载目录",
					Toast.LENGTH_LONG
				).show();
			}
			return;
		}
		if (requestCode == PICK_FILE_REQUEST && resultCode == RESULT_OK && data != null) {
			Uri uri = data.getData();
			if (uri != null) {
				Toast.makeText(this, "正在后台安全扫描...", Toast.LENGTH_SHORT).show();
				new Thread(new ScanRunnable(uri)).start();
			}
			return;
		}
		if (requestCode == PICK_WHITELIST_FILE_REQUEST
			&& resultCode == RESULT_OK && data != null) {
			final Uri uri = data.getData();
			if (uri == null) return;
			final String filename = queryDisplayName(uri);
			Toast.makeText(this, "正在计算脚本 SHA-256…", Toast.LENGTH_SHORT).show();
			new Thread(new Runnable() {
				@Override
				public void run() {
					try {
						byte[] bytes = readUriBytesLimited(
							uri,
							ScriptGuardClient.MAX_UPLOAD_BYTES
						);
						final String digest = VirusRules.sha256Hex(bytes);
						mainHandler.post(new Runnable() {
							@Override
							public void run() {
								if (digest.length() != 64) {
									Toast.makeText(
										MainActivity.this,
										"无法计算脚本哈希",
										Toast.LENGTH_LONG
									).show();
									return;
								}
								confirmWhitelistEntry(
									WhitelistStore.KIND_HASH,
									digest,
									filename,
									false
								);
							}
						});
					} catch (final Exception e) {
						mainHandler.post(new Runnable() {
							@Override
							public void run() {
								Toast.makeText(
									MainActivity.this,
									"读取脚本失败：" + e.getMessage(),
									Toast.LENGTH_LONG
								).show();
							}
						});
					}
				}
			}).start();
		}
	}

	private void requestCloudflareVerification(final Runnable retry) {
		cloudflareRetry = retry;
		new AlertDialog.Builder(this)
			.setTitle("需要 Cloudflare 人机验证")
			.setMessage("Cloudflare 已拦截当前网络请求。完成一次验证后会保存 Cookie，随后自动重试刚才的操作。")
			.setPositiveButton("打开人机验证", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					try {
						startActivityForResult(
							new Intent(
								MainActivity.this,
								CloudflareChallengeActivity.class
							),
							CLOUDFLARE_CHALLENGE_REQUEST
						);
					} catch (Exception e) {
						cloudflareRetry = null;
						Toast.makeText(
							MainActivity.this,
							"无法打开人机验证页面：" + e.getMessage(),
							Toast.LENGTH_LONG
						).show();
					}
				}
			})
			.setNegativeButton("取消", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					cloudflareRetry = null;
				}
			})
			.show();
	}

	private class ScanRunnable implements Runnable {
		private Uri uri;
		public ScanRunnable(Uri uri) { this.uri = uri; }

		@Override
		public void run() {
			try {
				InputStream is = getContentResolver().openInputStream(uri);
				ByteArrayOutputStream baos = new ByteArrayOutputStream();
				byte[] buffer = new byte[8192];
				int len;
				long totalRead = 0;

				while ((len = is.read(buffer)) != -1) {
					baos.write(buffer, 0, len);
					totalRead += len;
					if (totalRead > ScriptGuardClient.MAX_UPLOAD_BYTES) {
						is.close();
						throw new IllegalArgumentException("文件超过 20 MiB，无法上传扫描");
					}
				}
				is.close();

				final byte[] data = baos.toByteArray();
				final String filename = queryDisplayName(uri);
				final HybridScanResult scan = hybridScan(data, filename);

				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						if (scan.challengeRequired) {
							requestCloudflareVerification(new Runnable() {
								@Override
								public void run() {
									new Thread(new ScanRunnable(uri)).start();
								}
							});
						} else {
							showScanResultDialog(
								scan.dangerous,
								scan.details,
								uri,
								scan.cloudOnline
							);
						}
					}
				});

			} catch (final Exception e) {
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						Toast.makeText(MainActivity.this, getString(R.string.msg_read_failed, e.getMessage()), Toast.LENGTH_LONG).show();
					}
				});
			}
		}
	}

	private HybridScanResult hybridScan(byte[] data, String filename) {
		String digest = VirusRules.sha256Hex(data);
		if (WhitelistStore.isHashAllowed(this, digest)) {
			HybridScanResult allowed = new HybridScanResult();
			allowed.dangerous = false;
			allowed.cloudOnline = false;
			allowed.details = "文件：" + filename
				+ "\nSHA-256：" + digest
				+ "\n本地白名单：已命中，已跳过本地和云端阻塞。";
			return allowed;
		}
		if (VirusRules.isBlacklistedHash(digest)) {
			HybridScanResult blocked = new HybridScanResult();
			blocked.dangerous = true;
			blocked.cloudOnline = false;
			blocked.details = "文件：" + filename
				+ "\nSHA-256：" + digest
				+ "\n本地哈希黑名单：已命中，已阻止云端上传。";
			return blocked;
		}
		String content = new String(data, StandardCharsets.UTF_8);
		List<String> localHits = VirusRules.findDangerLines(content, 150);
		ScriptGuardClient.ScanResult cloud = ScriptGuardClient.scan(data, filename);

		HybridScanResult result = new HybridScanResult();
		result.cloudOnline = cloud.online;
		result.challengeRequired = cloud.challengeRequired;
		result.dangerous = !localHits.isEmpty() || (cloud.online && cloud.dangerous);

		StringBuilder details = new StringBuilder();
		details.append("文件：").append(filename).append("\n");
		if (!localHits.isEmpty()) {
			details.append("\n本地规则命中：\n");
			for (String line : localHits) {
				details.append(line).append("\n");
			}
		} else {
			details.append("\n本地规则：未命中\n");
		}
		details.append("\n").append(cloud.detailText());
		result.details = details.toString();
		return result;
	}

	private static class HybridScanResult {
		boolean dangerous;
		boolean cloudOnline;
		boolean challengeRequired;
		String details;
	}

	private String queryDisplayName(Uri uri) {
		Cursor cursor = null;
		try {
			cursor = getContentResolver().query(
				uri,
				new String[]{OpenableColumns.DISPLAY_NAME},
				null,
				null,
				null
			);
			if (cursor != null && cursor.moveToFirst()) {
				int index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME);
				if (index >= 0) {
					String name = cursor.getString(index);
					if (name != null && !name.trim().isEmpty()) return name;
				}
			}
		} catch (Exception ignored) {
		} finally {
			if (cursor != null) cursor.close();
		}
		String path = uri.getLastPathSegment();
		return path == null ? "uploaded-script" : path;
	}

	private void showScanResultDialog(
		boolean isDangerous,
		String resultContent,
		final Uri uri,
		boolean cloudOnline
	) {
		AlertDialog.Builder builder = new AlertDialog.Builder(this);
		if (isDangerous) {
			builder.setTitle("⚠️ 警告：发现高危代码！");
			builder.setMessage("本地或云端规则命中危险内容：\n\n"
				+ resultContent + "\n建议立即删除！");
			builder.setIcon(android.R.drawable.stat_sys_warning);
			builder.setPositiveButton("直接删除文件", new DialogInterface.OnClickListener() {
				@Override
				public void onClick(DialogInterface dialog, int which) {
					deleteDangerousFile(uri);
				}
			});
			builder.setNegativeButton("取消", null);
		} else {
			builder.setTitle("✅ 扫描完成");
			builder.setMessage(resultContent + "\n"
				+ (cloudOnline
					? "本地与云端均未发现已知危险特征。"
					: "本地规则未发现危险特征；云端本次不可用。"));
			builder.setIcon(android.R.drawable.ic_dialog_info);
			builder.setPositiveButton("我知道了", null);
		}
		builder.show();
	}

	private void deleteDangerousFile(final Uri uri) {
		new Thread(new Runnable() {
			@Override
			public void run() {
				try {
					int rows = getContentResolver().delete(uri, null, null);
					if (rows > 0) {
						mainHandler.post(new Runnable() {
							@Override
							public void run() {
								Toast.makeText(MainActivity.this, "✅ 文件已成功删除！", Toast.LENGTH_LONG).show();
							}
						});
					} else {
						deleteWithRoot(uri);
					}
				} catch (Exception e) {
					deleteWithRoot(uri);
				}
			}
		}).start();
	}

	private void deleteWithRoot(Uri uri) {
		try {
			String path = uri.getPath();
			if (path != null && !path.isEmpty()) {
				PrivilegedExecutor.run("rm -f \"" + path + "\"");
				mainHandler.post(new Runnable() {
					@Override
					public void run() {
						Toast.makeText(MainActivity.this, "✅ 已通过提权通道强制删除！", Toast.LENGTH_LONG).show();
					}
				});
				return;
			}
		} catch (Exception e) {
			e.printStackTrace();
		}
		mainHandler.post(new Runnable() {
			@Override
			public void run() {
				Toast.makeText(MainActivity.this, "❌ 删除失败，可能权限不足", Toast.LENGTH_LONG).show();
			}
		});
	}
}
