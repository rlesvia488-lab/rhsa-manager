package com.rhsa.manager.settings;

import jakarta.persistence.*;

/** One setting changed on the Settings page. No secrets: those are in the encrypted Vault file. */
@Entity
@Table(name = "app_setting")
public class AppSetting {
    @Id @Column(length = 64)
    public String name;
    @Column(name = "setting_value", length = 8000)
    public String value;
}
