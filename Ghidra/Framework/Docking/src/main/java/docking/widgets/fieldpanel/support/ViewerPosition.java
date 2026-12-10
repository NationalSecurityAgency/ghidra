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
package docking.widgets.fieldpanel.support;

import java.math.BigInteger;
import java.util.Objects;

/**
 * Records the current top of screen position of the viewer.
 */
public class ViewerPosition {

	private BigInteger index;
	private int xOffset;
	private int yOffset;

	/**
	 * Construct a new viewer position with the given index, xOffset and yOffset.
	 * @param index the index of the layout displayed at the top of the screen.
	 * @param xOffset The horizontal scroll position
	 * @param yOffset the vertical position of the layout at the top of the screen.
	 * If the layout is totally visible, then the yOffset will be 0. Otherwise,
	 * it will be &lt; 0 indicating that it begins above the top of the screen.
	 */
	public ViewerPosition(BigInteger index, int xOffset, int yOffset) {
		this.index = index;
		this.xOffset = xOffset;
		this.yOffset = yOffset;
	}

	public ViewerPosition(int index, int xOffset, int yOffset) {
		this(BigInteger.valueOf(index), xOffset, yOffset);
	}

	/**
	 * {@return the int index of the item at the top of the screen}
	 */
	public final int getIndexAsInt() {
		return index.intValue();
	}

	/**
	 * {@return the index of the item at the top of the screen}
	 */
	public final BigInteger getIndex() {
		return index;
	}

	/**
	 * {@return the horizontal scroll position}
	 */
	public final int getXOffset() {
		return xOffset;
	}

	/**
	 * {@return the y coordinate of the layout at the top of the screen}
	 */
	public final int getYOffset() {
		return yOffset;
	}

	@Override
	public int hashCode() {
		return Objects.hash(index, Integer.valueOf(xOffset), Integer.valueOf(yOffset));
	}

	@Override
	public boolean equals(Object obj) {
		if (this == obj) {
			return true;
		}
		if (obj == null) {
			return false;
		}
		if (getClass() != obj.getClass()) {
			return false;
		}
		ViewerPosition other = (ViewerPosition) obj;
		return Objects.equals(index, other.index) && xOffset == other.xOffset &&
			yOffset == other.yOffset;
	}

	@Override
	public String toString() {
		return "Index = " + index + ", xOffset = " + xOffset +
			", yOffset = " + yOffset;
	}

}
