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
package ghidra.program.model.lang;

import java.io.IOException;

import ghidra.app.plugin.processors.sleigh.SleighLanguage;
import ghidra.app.plugin.processors.sleigh.UniqueLayout;
import ghidra.app.plugin.processors.sleigh.template.*;
import ghidra.program.model.address.AddressFactory;
import ghidra.program.model.pcode.Encoder;
import ghidra.program.model.pcode.PcodeOp;
import ghidra.xml.XmlParseException;
import ghidra.xml.XmlPullParser;

/**
 * An injection that replaces a CALL with no (empty) p-code.
 * This class is designed to be built internally by the PcodeInjectLibrary.
 * Injection can be delayed, meaning that a p-code CALL op should not be immediately replaced
 * with nothing; the effect of the CALL is intended to be present but hidden.
 * The CALL can be flagged as needing flow modification, in addition to the injection. The
 * analysis engine should assume the CALL is not executed under ordinary circumstances and alter
 * surrounding control-flow so that the CALL isn't reached.
 */
public class InjectPayloadEmpty extends InjectPayloadCallfixup {

	/**
	 * Generate a placeholder p-code op:   tmp:1 = 0;
	 * @param language is the language for address spaces and UniqueLayout
	 * @return the template
	 */
	public static ConstructTpl buildEmptyTemplate(SleighLanguage language) {
		// 
		AddressFactory addressFactory = language.getAddressFactory();
		ConstTpl constSpace = new ConstTpl(addressFactory.getConstantSpace());
		ConstTpl tmpSpace = new ConstTpl(addressFactory.getUniqueSpace());
		ConstTpl sizeOne = new ConstTpl(ConstTpl.REAL, 1);
		VarnodeTpl invars[] = new VarnodeTpl[1];
		invars[0] = new VarnodeTpl(constSpace, new ConstTpl(ConstTpl.REAL, 0), sizeOne);
		ConstTpl tmpOff = new ConstTpl(ConstTpl.REAL, UniqueLayout.INJECT.getOffset(language));
		VarnodeTpl outvar = new VarnodeTpl(tmpSpace, tmpOff, sizeOne);
		OpTpl opvec[] = new OpTpl[1];
		opvec[0] = new OpTpl(PcodeOp.COPY, outvar, invars);
		return new ConstructTpl(opvec);
	}

	public InjectPayloadEmpty(String nm, ConstructTpl empty) {
		super(empty, nm);
		source = "Internal";
	}

	@Override
	public void encode(Encoder encoder) throws IOException {
		// Write nothing to stream. Object is built internally by the PcodeInjectLibrary
	}

	@Override
	public void restoreXml(XmlPullParser parser, SleighLanguage language) throws XmlParseException {
		throw new UnsupportedOperationException("restoreXml for InjectPayloadEmpty is unsupported");
	}

	@Override
	public boolean isEquivalent(InjectPayload obj) {
		if (getClass() != obj.getClass()) {
			return false;
		}
		return super.isEquivalent(obj);
	}
}
