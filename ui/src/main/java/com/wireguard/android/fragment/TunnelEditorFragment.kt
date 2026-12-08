/*
 * Copyright © 2017-2025 WireGuard LLC. All Rights Reserved.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.wireguard.android.fragment

import android.content.Context
import android.os.Bundle
import android.text.InputType
import android.util.Log
import android.view.LayoutInflater
import android.view.Menu
import android.view.MenuInflater
import android.view.MenuItem
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.view.inputmethod.InputMethodManager
import android.widget.ArrayAdapter
import android.widget.EditText
import android.widget.Toast
import androidx.core.os.BundleCompat
import androidx.core.view.MenuProvider
import androidx.core.widget.doAfterTextChanged
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.lifecycleScope
import com.google.android.material.dialog.MaterialAlertDialogBuilder
import com.google.android.material.snackbar.Snackbar
import com.wireguard.android.Application
import com.wireguard.android.R
import com.wireguard.android.backend.Tunnel
import com.wireguard.android.databinding.TunnelEditorFragmentBinding
import com.wireguard.android.model.ObservableTunnel
import com.wireguard.android.turn.TurnSettings
import com.wireguard.android.util.AdminKnobs
import com.wireguard.android.util.BiometricAuthenticator
import com.wireguard.android.util.ErrorMessages
import com.wireguard.android.viewmodel.ConfigProxy
import com.wireguard.config.Config
import kotlinx.coroutines.launch

/**
 * Fragment for editing a WireGuard configuration.
 */
class TunnelEditorFragment : BaseFragment(), MenuProvider {
    private var haveShownKeys = false
    private var binding: TunnelEditorFragmentBinding? = null
    private var tunnel: ObservableTunnel? = null

    private val vkCredentialProfileIds = listOf(
        "web_app",
        "mvk_app",
        "web_video_app",
        "mvk_video_app",
        "vk_id_auth_app",
        "official_android_app",
        "official_iphone_app",
        "official_ipad_app",
        "official_windows_app",
    )

    private fun onConfigLoaded(config: Config) {
        val currentTurn = tunnel?.turnSettings
        binding?.config = ConfigProxy(config, currentTurn)
        binding?.executePendingBindings()
        updateTurnModeSpinner()
        updateTurnVkLinkSpinner()
        updateTurnPeerTypeSpinner()
        updateTurnVkCredentialsProfileSpinner()
    }

    private fun updateTurnModeSpinner() {
        binding?.apply {
            val currentMode = config?.turn?.mode ?: "vk_link"
            val modeText = when (currentMode) {
                "wb" -> getString(R.string.turn_mode_wb)
                "vk_workspace" -> getString(R.string.turn_mode_vk_workspace)
                else -> getString(R.string.turn_mode_vk_link)
            }
            if (turnModeSpinner.text.toString() != modeText) {
                turnModeSpinner.setText(modeText, false)
            }
        }
    }

    private fun updateTurnPeerTypeSpinner() {
        binding?.apply {
            val currentPeerType = config?.turn?.peerType ?: "proxy_v2_meta"
            val peerTypeText = when (currentPeerType) {
                "proxy_v2" -> getString(R.string.turn_peer_type_proxy_v2)
                "proxy_v1" -> getString(R.string.turn_peer_type_proxy_v1)
                "wireguard" -> getString(R.string.turn_peer_type_wireguard)
                else -> getString(R.string.turn_peer_type_proxy_v2_meta)
            }
            if (turnPeerTypeSpinner.text.toString() != peerTypeText) {
                turnPeerTypeSpinner.setText(peerTypeText, false)
            }
        }
    }

    private fun updateTurnVkLinkSpinner() {
        binding?.apply {
            val links = config?.turn?.vkLinkOptionsList().orEmpty()
            val adapter = ArrayAdapter(requireContext(), android.R.layout.simple_dropdown_item_1line, links)
            turnVkLinkSpinner.setAdapter(adapter)
            val selectedLink = config?.turn?.vkLink.orEmpty().ifBlank { links.firstOrNull().orEmpty() }
            if (selectedLink.isNotBlank() && turnVkLinkSpinner.text.toString() != selectedLink) {
                turnVkLinkSpinner.setText(selectedLink, false)
                config?.turn?.vkLink = selectedLink
            }
        }
    }

    private fun vkCredentialProfileLabel(profile: String): String {
        return when (profile) {
            "mvk_app" -> getString(R.string.turn_vk_credentials_profile_mvk_app)
            "web_video_app" -> getString(R.string.turn_vk_credentials_profile_web_video_app)
            "mvk_video_app" -> getString(R.string.turn_vk_credentials_profile_mvk_video_app)
            "vk_id_auth_app" -> getString(R.string.turn_vk_credentials_profile_vk_id_auth_app)
            "official_android_app" -> getString(R.string.turn_vk_credentials_profile_official_android_app)
            "official_iphone_app" -> getString(R.string.turn_vk_credentials_profile_official_iphone_app)
            "official_ipad_app" -> getString(R.string.turn_vk_credentials_profile_official_ipad_app)
            "official_windows_app" -> getString(R.string.turn_vk_credentials_profile_official_windows_app)
            else -> getString(R.string.turn_vk_credentials_profile_web_app)
        }
    }

    private fun updateTurnVkCredentialsProfilesText() {
        binding?.apply {
            val selected = config?.turn?.vkCredentialsProfilesList().orEmpty()
            val text = if (selected.size in 1..2) {
                selected.joinToString(", ") { vkCredentialProfileLabel(it) }
            } else {
                getString(R.string.turn_vk_credentials_profiles_count, selected.size)
            }
            turnVkCredentialsProfileSpinner.setText(text, false)
        }
    }

    private fun updateTurnVkCredentialsProfileSpinner() {
        binding?.apply {
            val autoSwitch = config?.turn?.autoSwitchVkCredentials == true
            turnVkCredentialsProfileLayout.hint = getString(
                if (autoSwitch) R.string.turn_vk_credentials_profiles else R.string.turn_vk_credentials_profile
            )
            if (autoSwitch) {
                turnVkCredentialsProfileSpinner.setAdapter(null)
                updateTurnVkCredentialsProfilesText()
                return
            }
            val adapter = ArrayAdapter.createFromResource(
                requireContext(),
                R.array.turn_vk_credentials_profile_options,
                android.R.layout.simple_dropdown_item_1line
            )
            turnVkCredentialsProfileSpinner.setAdapter(adapter)
            val currentProfile = config?.turn?.vkCredentialsProfile ?: "web_app"
            val profileText = vkCredentialProfileLabel(currentProfile)
            if (turnVkCredentialsProfileSpinner.text.toString() != profileText) {
                turnVkCredentialsProfileSpinner.setText(profileText, false)
            }
        }
    }

    private fun showTurnVkCredentialsProfilesDialog() {
        val binding = binding ?: return
        val config = binding.config ?: return
        val current = config.turn.vkCredentialsProfilesList().toMutableSet()
        val profileErrors = tunnel?.name
            ?.let { Application.getTurnProxyManager().getRuntimeStatus(it).vkCredentialsProfileErrors }
            .orEmpty()
        val labels = vkCredentialProfileIds.map { profile ->
            val baseLabel = vkCredentialProfileLabel(profile)
            val errors = profileErrors[profile] ?: 0
            getString(R.string.turn_vk_credentials_profile_errors, baseLabel, errors)
        }.toTypedArray()
        val checked = vkCredentialProfileIds.map { it in current }.toBooleanArray()
        MaterialAlertDialogBuilder(requireContext())
            .setTitle(R.string.turn_vk_credentials_profiles)
            .setMultiChoiceItems(labels, checked) { _, which, isChecked ->
                val profile = vkCredentialProfileIds[which]
                if (isChecked) current.add(profile) else current.remove(profile)
            }
            .setPositiveButton(android.R.string.ok) { _, _ ->
                val selected = vkCredentialProfileIds.filter { it in current }.ifEmpty {
                    TurnSettings.DEFAULT_VK_CREDENTIALS_PROFILES
                }
                config.turn.vkCredentialsProfiles = selected.joinToString(",")
                if (config.turn.vkCredentialsProfile !in selected) {
                    config.turn.vkCredentialsProfile = selected.first()
                }
                updateTurnVkCredentialsProfilesText()
            }
            .setNegativeButton(android.R.string.cancel, null)
            .show()
    }

    private fun onConfigSaved(savedTunnel: Tunnel, throwable: Throwable?) {
        val ctx = activity ?: Application.get()
        if (throwable == null) {
            val message = ctx.getString(R.string.config_save_success, savedTunnel.name)
            Log.d(TAG, message)
            Toast.makeText(ctx, message, Toast.LENGTH_SHORT).show()
            onFinished()
        } else {
            val error = ErrorMessages[throwable]
            val message = ctx.getString(R.string.config_save_error, savedTunnel.name, error)
            Log.e(TAG, message, throwable)
            val binding = binding
            if (binding != null)
                Snackbar.make(binding.mainContainer, message, Snackbar.LENGTH_LONG).show()
            else
                Toast.makeText(ctx, message, Toast.LENGTH_SHORT).show()
        }
    }

    override fun onCreateMenu(menu: Menu, menuInflater: MenuInflater) {
        menuInflater.inflate(R.menu.config_editor, menu)
    }

    override fun onCreateView(
        inflater: LayoutInflater, container: ViewGroup?,
        savedInstanceState: Bundle?
    ): View? {
        super.onCreateView(inflater, container, savedInstanceState)
        binding = TunnelEditorFragmentBinding.inflate(inflater, container, false)
        binding?.apply {
            executePendingBindings()
            privateKeyTextLayout.setEndIconOnClickListener { config?.`interface`?.generateKeyPair() }
        }
        return binding?.root
    }

    override fun onViewCreated(view: View, savedInstanceState: Bundle?) {
        super.onViewCreated(view, savedInstanceState)
        requireActivity().addMenuProvider(this, viewLifecycleOwner, Lifecycle.State.RESUMED)

        // Setup TURN mode dropdown
        binding?.apply {
            val turnModeAdapter = ArrayAdapter.createFromResource(
                requireContext(),
                R.array.turn_mode_options,
                android.R.layout.simple_dropdown_item_1line
            )
            turnModeSpinner.setAdapter(turnModeAdapter)

            val turnPeerTypeAdapter = ArrayAdapter.createFromResource(
                requireContext(),
                R.array.turn_peer_type_options,
                android.R.layout.simple_dropdown_item_1line
            )
            turnPeerTypeSpinner.setAdapter(turnPeerTypeAdapter)

            val turnVkCredsAdapter = ArrayAdapter.createFromResource(
                requireContext(),
                R.array.turn_vk_credentials_profile_options,
                android.R.layout.simple_dropdown_item_1line
            )
            turnVkCredentialsProfileSpinner.setAdapter(turnVkCredsAdapter)

            val currentMode = config?.turn?.mode ?: "vk_link"
            val modeIndex = when (currentMode) {
                "wb" -> 1
                "vk_workspace" -> 2
                else -> 0
            }
            if (turnModeSpinner.text.isNotEmpty()) {
                val currentText = turnModeSpinner.text.toString()
                val existingIndex = turnModeAdapter.getPosition(currentText)
                if (existingIndex != modeIndex) {
                    turnModeSpinner.setText(turnModeAdapter.getItem(modeIndex) ?: "", false)
                }
            } else {
                turnModeSpinner.setText(turnModeAdapter.getItem(modeIndex) ?: "", false)
            }

            turnModeSpinner.setOnItemClickListener { _, _, position, _ ->
                config?.turn?.mode = when (position) {
                    1 -> "wb"
                    2 -> "vk_workspace"
                    else -> "vk_link"
                }
            }

            updateTurnVkLinkSpinner()
            turnVkLinkSpinner.setOnItemClickListener { _, _, position, _ ->
                config?.turn?.vkLinkOptionsList()?.getOrNull(position)?.let { link ->
                    config?.turn?.vkLink = link
                }
            }
            turnVkLinksText.doAfterTextChanged {
                updateTurnVkLinkSpinner()
            }
            turnAutoSwitchVkCredentialsSwitch.setOnClickListener {
                it.post {
                    updateTurnVkLinkSpinner()
                    updateTurnVkCredentialsProfileSpinner()
                }
            }

            val currentPeerType = config?.turn?.peerType ?: "proxy_v2_meta"
            val peerTypeIndex = when (currentPeerType) {
                "proxy_v2" -> 1
                "proxy_v1" -> 2
                "wireguard" -> 3
                else -> 0
            }
            if (turnPeerTypeSpinner.text.isNotEmpty()) {
                val currentText = turnPeerTypeSpinner.text.toString()
                val existingIndex = turnPeerTypeAdapter.getPosition(currentText)
                if (existingIndex != peerTypeIndex) {
                    turnPeerTypeSpinner.setText(turnPeerTypeAdapter.getItem(peerTypeIndex) ?: "", false)
                }
            } else {
                turnPeerTypeSpinner.setText(turnPeerTypeAdapter.getItem(peerTypeIndex) ?: "", false)
            }

            turnPeerTypeSpinner.setOnItemClickListener { _, _, position, _ ->
                config?.turn?.peerType = when (position) {
                    1 -> "proxy_v2"
                    2 -> "proxy_v1"
                    3 -> "wireguard"
                    else -> "proxy_v2_meta"
                }
            }

            val currentProfile = config?.turn?.vkCredentialsProfile ?: "web_app"
            val profileIndex = when (currentProfile) {
                "mvk_app" -> 1
                "web_video_app" -> 2
                "mvk_video_app" -> 3
                "vk_id_auth_app" -> 4
                "official_android_app" -> 5
                "official_iphone_app" -> 6
                "official_ipad_app" -> 7
                "official_windows_app" -> 8
                else -> 0
            }
            if (turnVkCredentialsProfileSpinner.text.isNotEmpty()) {
                val currentText = turnVkCredentialsProfileSpinner.text.toString()
                val existingIndex = turnVkCredsAdapter.getPosition(currentText)
                if (existingIndex != profileIndex) {
                    turnVkCredentialsProfileSpinner.setText(turnVkCredsAdapter.getItem(profileIndex) ?: "", false)
                }
            } else {
                turnVkCredentialsProfileSpinner.setText(turnVkCredsAdapter.getItem(profileIndex) ?: "", false)
            }

            turnVkCredentialsProfileSpinner.setOnItemClickListener { _, _, position, _ ->
                if (config?.turn?.autoSwitchVkCredentials == true) {
                    showTurnVkCredentialsProfilesDialog()
                    return@setOnItemClickListener
                }
                config?.turn?.vkCredentialsProfile = when (position) {
                    1 -> "mvk_app"
                    2 -> "web_video_app"
                    3 -> "mvk_video_app"
                    4 -> "vk_id_auth_app"
                    5 -> "official_android_app"
                    6 -> "official_iphone_app"
                    7 -> "official_ipad_app"
                    8 -> "official_windows_app"
                    else -> "web_app"
                }
            }
            turnVkCredentialsProfileSpinner.setOnClickListener {
                if (config?.turn?.autoSwitchVkCredentials == true) {
                    showTurnVkCredentialsProfilesDialog()
                }
            }
        }
    }

    override fun onDestroyView() {
        activity?.window?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
        binding = null
        super.onDestroyView()
    }

    private fun onFinished() {
        // Hide the keyboard; it rarely goes away on its own.
        val activity = activity ?: return
        val focusedView = activity.currentFocus
        if (focusedView != null) {
            val inputManager = activity.getSystemService(Context.INPUT_METHOD_SERVICE) as? InputMethodManager
            inputManager?.hideSoftInputFromWindow(
                focusedView.windowToken,
                InputMethodManager.HIDE_NOT_ALWAYS
            )
        }
        parentFragmentManager.popBackStackImmediate()

        // If we just made a new one, save it to select the details page.
        if (selectedTunnel != tunnel)
            selectedTunnel = tunnel
    }

    override fun onMenuItemSelected(menuItem: MenuItem): Boolean {
        if (menuItem.itemId == R.id.menu_action_save) {
            binding ?: return false
            val currentTunnel = tunnel
            val currentActivity = requireActivity()
            val (newConfig, newTurnSettings) = try {
                val configProxy = binding!!.config!!
                val wgConfig = configProxy.resolve()
                val turn = try {
                    configProxy.resolveTurnSettings()
                } catch (e: Throwable) {
                    throw e
                }
                wgConfig to turn
            } catch (e: Throwable) {
                val error = ErrorMessages[e]
                val tunnelName = if (tunnel == null) binding!!.name else tunnel!!.name
                val message = getString(R.string.config_save_error, tunnelName, error)
                Log.e(TAG, message, e)
                Snackbar.make(binding!!.mainContainer, error, Snackbar.LENGTH_LONG).show()
                return false
            }
            val tunnelName = binding!!.name
            if (currentTunnel != null && currentTunnel.name == tunnelName) {
                onFinished()
                currentActivity.lifecycleScope.launch {
                    try {
                        Application.getTunnelManager().setTunnelConfig(currentTunnel, newConfig, newTurnSettings)
                    } catch (e: Throwable) {
                        val error = ErrorMessages[e]
                        val message = getString(R.string.config_save_error, currentTunnel.name, error)
                        Log.e(TAG, message, e)
                        Toast.makeText(currentActivity, message, Toast.LENGTH_SHORT).show()
                    }
                }
                return true
            }

            currentActivity.lifecycleScope.launch {
                when {
                    tunnel == null -> {
                        Log.d(TAG, "Attempting to create new tunnel " + binding!!.name)
                        val manager = Application.getTunnelManager()
                        try {
                            onTunnelCreated(
                                manager.create(binding!!.name!!, newConfig, newTurnSettings),
                                null,
                            )
                        } catch (e: Throwable) {
                            onTunnelCreated(null, e)
                        }
                    }

                    currentTunnel!!.name != binding!!.name -> {
                        Log.d(TAG, "Attempting to rename tunnel to " + binding!!.name)
                        try {
                            currentTunnel.setNameAsync(binding!!.name!!)
                            onTunnelRenamed(currentTunnel, newConfig, null)
                            Application.getTunnelManager().setTunnelConfig(currentTunnel, newConfig, newTurnSettings)
                        } catch (e: Throwable) {
                            onTunnelRenamed(currentTunnel, newConfig, e)
                        }
                    }

                    else -> {
                        Log.d(TAG, "Attempting to save config of " + currentTunnel.name)
                        try {
                            Application.getTunnelManager().setTunnelConfig(currentTunnel, newConfig, newTurnSettings)
                            onConfigSaved(currentTunnel, null)
                        } catch (e: Throwable) {
                            onConfigSaved(currentTunnel, e)
                        }
                    }
                }
            }
            return true
        }
        return false
    }

    @Suppress("UNUSED_PARAMETER")
    fun onRequestSetExcludedIncludedApplications(view: View?) {
        if (binding != null) {
            var isExcluded = true
            var selectedApps = ArrayList(binding!!.config!!.`interface`.excludedApplications)
            if (selectedApps.isEmpty()) {
                selectedApps = ArrayList(binding!!.config!!.`interface`.includedApplications)
                if (selectedApps.isNotEmpty())
                    isExcluded = false
            }
            val fragment = AppListDialogFragment.newInstance(selectedApps, isExcluded)
            childFragmentManager.setFragmentResultListener(AppListDialogFragment.REQUEST_SELECTION, viewLifecycleOwner) { _, bundle ->
                requireNotNull(binding) { "Tried to set excluded/included apps while no view was loaded" }
                val newSelections = requireNotNull(bundle.getStringArray(AppListDialogFragment.KEY_SELECTED_APPS))
                val excluded = requireNotNull(bundle.getBoolean(AppListDialogFragment.KEY_IS_EXCLUDED))
                if (excluded) {
                    binding!!.config!!.`interface`.includedApplications.clear()
                    binding!!.config!!.`interface`.excludedApplications.apply {
                        clear()
                        addAll(newSelections)
                    }
                } else {
                    binding!!.config!!.`interface`.excludedApplications.clear()
                    binding!!.config!!.`interface`.includedApplications.apply {
                        clear()
                        addAll(newSelections)
                    }
                }
            }
            fragment.show(childFragmentManager, null)
        }
    }

    override fun onSaveInstanceState(outState: Bundle) {
        if (binding != null) outState.putParcelable(KEY_LOCAL_CONFIG, binding!!.config)
        outState.putString(KEY_ORIGINAL_NAME, if (tunnel == null) null else tunnel!!.name)
        super.onSaveInstanceState(outState)
    }

    override fun onSelectedTunnelChanged(
        oldTunnel: ObservableTunnel?,
        newTunnel: ObservableTunnel?
    ) {
        tunnel = newTunnel
        if (binding == null) return
        binding!!.config = ConfigProxy()
        if (tunnel != null) {
            binding!!.name = tunnel!!.name
            lifecycleScope.launch {
                try {
                    onConfigLoaded(tunnel!!.getConfigAsync())
                } catch (_: Throwable) {
                }
            }
        } else {
            binding!!.name = ""
        }
    }

    private fun onTunnelCreated(newTunnel: ObservableTunnel?, throwable: Throwable?) {
        val ctx = activity ?: Application.get()
        if (throwable == null) {
            tunnel = newTunnel
            val message = ctx.getString(R.string.tunnel_create_success, tunnel!!.name)
            Log.d(TAG, message)
            Toast.makeText(ctx, message, Toast.LENGTH_SHORT).show()
            onFinished()
        } else {
            val error = ErrorMessages[throwable]
            val message = ctx.getString(R.string.tunnel_create_error, error)
            Log.e(TAG, message, throwable)
            val binding = binding
            if (binding != null)
                Snackbar.make(binding.mainContainer, message, Snackbar.LENGTH_LONG).show()
            else
                Toast.makeText(ctx, message, Toast.LENGTH_SHORT).show()
        }
    }

    private suspend fun onTunnelRenamed(
        renamedTunnel: ObservableTunnel, newConfig: Config,
        throwable: Throwable?
    ) {
        val ctx = activity ?: Application.get()
        if (throwable == null) {
            val message = ctx.getString(R.string.tunnel_rename_success, renamedTunnel.name)
            Log.d(TAG, message)
            // Now save the rest of configuration changes.
            Log.d(TAG, "Attempting to save config of renamed tunnel " + tunnel!!.name)
            try {
                renamedTunnel.setConfigAsync(newConfig)
                onConfigSaved(renamedTunnel, null)
            } catch (e: Throwable) {
                onConfigSaved(renamedTunnel, e)
            }
        } else {
            val error = ErrorMessages[throwable]
            val message = ctx.getString(R.string.tunnel_rename_error, error)
            Log.e(TAG, message, throwable)
            val binding = binding
            if (binding != null)
                Snackbar.make(binding.mainContainer, message, Snackbar.LENGTH_LONG).show()
            else
                Toast.makeText(ctx, message, Toast.LENGTH_SHORT).show()
        }
    }

    override fun onViewStateRestored(savedInstanceState: Bundle?) {
        binding ?: return
        binding!!.fragment = this
        if (savedInstanceState == null) {
            onSelectedTunnelChanged(null, selectedTunnel)
        } else {
            tunnel = selectedTunnel
            val config = BundleCompat.getParcelable(savedInstanceState, KEY_LOCAL_CONFIG, ConfigProxy::class.java)!!
            val originalName = savedInstanceState.getString(KEY_ORIGINAL_NAME)
            if (tunnel != null && tunnel!!.name != originalName) onSelectedTunnelChanged(null, tunnel) else binding!!.config = config
        }
        super.onViewStateRestored(savedInstanceState)
    }

    private var showingAuthenticator = false

    fun onKeyClick(view: View) = onKeyFocusChange(view, true)

    fun onKeyFocusChange(view: View, isFocused: Boolean) {
        if (!isFocused || showingAuthenticator) return
        val edit = view as? EditText ?: return
        if (edit.inputType == InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD) return
        if (!haveShownKeys && edit.text.isNotEmpty()) {
            if (AdminKnobs.disableConfigExport) return
            showingAuthenticator = true
            BiometricAuthenticator.authenticate(R.string.biometric_prompt_private_key_title, this) {
                showingAuthenticator = false
                when (it) {
                    is BiometricAuthenticator.Result.Success, is BiometricAuthenticator.Result.HardwareUnavailableOrDisabled -> {
                        haveShownKeys = true
                        showPrivateKey(edit)
                    }

                    is BiometricAuthenticator.Result.Failure -> {
                        Snackbar.make(
                            binding!!.mainContainer,
                            it.message,
                            Snackbar.LENGTH_SHORT
                        ).show()
                    }

                    is BiometricAuthenticator.Result.Cancelled -> {}
                }
            }
        } else {
            showPrivateKey(edit)
        }
    }

    private fun showPrivateKey(edit: EditText) {
        activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        edit.inputType = InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
    }

    companion object {
        private const val KEY_LOCAL_CONFIG = "local_config"
        private const val KEY_ORIGINAL_NAME = "original_name"
        private const val TAG = "WireGuard/TunnelEditorFragment"
    }
}
