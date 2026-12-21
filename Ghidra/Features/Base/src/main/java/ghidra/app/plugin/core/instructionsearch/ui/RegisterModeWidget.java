/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.plugin.core.instructionsearch.ui;

import javax.swing.JPanel;

import docking.widgets.checkbox.GCheckBox;

/**
 * An Instruction Search GUI element for the {@link InsertBytesWidget}.
 */
public class RegisterModeWidget extends ControlPanelWidget {

	private GCheckBox useLowBitCodeModeCb;
	private InsertBytesWidget parent;
	private boolean useLowBitCodeMode;

	public RegisterModeWidget(InsertBytesWidget parent, boolean useLowBitCodeMode) {
		super("Register Mode");
		this.parent = parent;
		this.useLowBitCodeMode = useLowBitCodeMode;
	}

	@Override
	protected JPanel createContent() {
		JPanel mainPanel = new JPanel();

		useLowBitCodeModeCb = new GCheckBox("Use Low Bit Code");
		useLowBitCodeModeCb.setSelected(useLowBitCodeMode);

		mainPanel.add(useLowBitCodeModeCb);

		useLowBitCodeModeCb.addActionListener(e -> {
			parent.setLowBitCodeMode(useLowBitCodeModeCb.isSelected());
		});

		return mainPanel;
	}

}
